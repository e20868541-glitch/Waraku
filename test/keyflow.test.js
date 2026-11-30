'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig } = require('../server/config');
const { sqliteAdapter, supabaseAdapter, SQLITE_STATEMENTS } = require('../server/db');
const { createApp } = require('../server/index');

const HWID = 'A1B2C3D4-E5F6-7890-ABCD-EF0123456789';

/** Boots the app on a random port with a fake clock and fake external APIs. */
async function boot(envOverrides = {}, { turnstileOk = true, lvOk = true } = {}) {
  const cfg = loadConfig({ SESSION_SECRET: 'test', ADMIN_PASSWORD: 'pw', LINKVERTISE_MIN_SECONDS: '10', ...envOverrides });
  let clock = 1_800_000_000_000;
  const fakeFetch = async (url) => {
    if (String(url).includes('turnstile')) return { json: async () => ({ success: turnstileOk }) };
    if (String(url).includes('anti_bypassing')) return { text: async () => (lvOk ? 'TRUE' : 'FALSE') };
    throw new Error('unexpected fetch ' + url);
  };
  const app = createApp({ cfg, db: sqliteAdapter(':memory:'), fetchImpl: fakeFetch, now: () => clock });
  const server = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  let cookie = '';
  const req = async (path, { method = 'GET', body, raw } = {}) => {
    const res = await fetch(base + path, {
      method,
      redirect: 'manual',
      headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(cookie ? { cookie } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    if (raw) return res;
    return { status: res.status, data: await res.json() };
  };
  return {
    req,
    advance: (ms) => { clock += ms; },
    clearCookie: () => { cookie = ''; },
    close: () => server.close(),
  };
}

async function runFlow(t, cps = 1) {
  let s = await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
  assert.equal(s.data.stage, 'captcha');
  s = await t.req('/api/flow/captcha', { method: 'POST', body: { token: 'x' } });
  assert.equal(s.data.stage, 'checkpoint');
  for (let i = 1; i <= cps; i++) {
    const go = await t.req('/api/flow/checkpoint', { method: 'POST', body: {} });
    const target = new URL(decodeURIComponent(go.data.url.split('target=')[1]));
    t.advance(11_000);
    const cb = await t.req(target.pathname + target.search + '&hash=devhash0000000000', { raw: true });
    assert.equal(cb.headers.get('location'), '/getkey');
  }
  return (await t.req('/api/flow/state')).data;
}

test('full flow issues a 24h key bound to the HWID', async () => {
  const t = await boot();
  try {
    const state = await runFlow(t);
    assert.equal(state.stage, 'done');
    assert.match(state.key, /^WARAKU-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);

    const ok = await t.req(`/api/v1/key/validate?key=${state.key}&hwid=${HWID}`);
    assert.equal(ok.data.valid, true);
    assert.equal(ok.data.remainingSeconds, 24 * 3600);

    const other = await t.req(`/api/v1/key/validate?key=${state.key}&hwid=OTHERDEVICE123`);
    assert.equal(other.data.status, 'hwid_mismatch');

    t.advance(24 * 3600 * 1000 + 1);
    const exp = await t.req(`/api/v1/key/validate?key=${state.key}&hwid=${HWID}`);
    assert.equal(exp.data.status, 'expired');
  } finally {
    t.close();
  }
});

test('same HWID gets its existing key back instead of a new flow', async () => {
  const t = await boot();
  try {
    const first = await runFlow(t);
    t.clearCookie();
    const again = await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    assert.equal(again.data.stage, 'done');
    assert.equal(again.data.key, first.key);
  } finally {
    t.close();
  }
});

test('multiple checkpoints are all required', async () => {
  const t = await boot({ CHECKPOINTS: '3' });
  try {
    const state = await runFlow(t, 3);
    assert.equal(state.stage, 'done');
  } finally {
    t.close();
  }
});

test('returning from Linkvertise too fast is rejected', async () => {
  const t = await boot();
  try {
    await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    await t.req('/api/flow/captcha', { method: 'POST', body: { token: 'x' } });
    const go = await t.req('/api/flow/checkpoint', { method: 'POST', body: {} });
    const target = new URL(decodeURIComponent(go.data.url.split('target=')[1]));
    t.advance(2000);
    const cb = await t.req(target.pathname + target.search, { raw: true });
    assert.equal(cb.headers.get('location'), '/getkey?error=too_fast');
  } finally {
    t.close();
  }
});

test('callback without starting the checkpoint or with a forged token is a bypass', async () => {
  const t = await boot();
  try {
    await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    await t.req('/api/flow/captcha', { method: 'POST', body: { token: 'x' } });
    let cb = await t.req('/getkey/callback?cp=1&t=forged', { raw: true });
    assert.equal(cb.headers.get('location'), '/getkey?error=bypass');
    await t.req('/api/flow/checkpoint', { method: 'POST', body: {} });
    t.advance(20_000);
    cb = await t.req('/getkey/callback?cp=1&t=forged', { raw: true });
    assert.equal(cb.headers.get('location'), '/getkey?error=bypass');
  } finally {
    t.close();
  }
});

test('failed captcha does not advance', async () => {
  const t = await boot({}, { turnstileOk: false });
  try {
    await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    const r = await t.req('/api/flow/captcha', { method: 'POST', body: { token: 'x' } });
    assert.equal(r.status, 400);
    assert.equal((await t.req('/api/flow/state')).data.stage, 'captcha');
  } finally {
    t.close();
  }
});

test('Linkvertise anti-bypass hash is checked when a token is configured', async () => {
  const t = await boot({ LINKVERTISE_USER_ID: '123456', LINKVERTISE_API_TOKEN: 'tok', PUBLIC_URL: 'http://x' }, { lvOk: false });
  try {
    await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    await t.req('/api/flow/captcha', { method: 'POST', body: { token: 'x' } });
    const go = await t.req('/api/flow/checkpoint', { method: 'POST', body: {} });
    assert.match(go.data.url, /^https:\/\/link-to\.net\/123456\/\d+\/dynamic\?r=/);
    const target = new URL(Buffer.from(new URL(go.data.url).searchParams.get('r'), 'base64').toString());
    t.advance(20_000);
    const cb = await t.req(target.pathname + target.search + '&hash=abcdefabcdefabcdef12', { raw: true });
    assert.equal(cb.headers.get('location'), '/getkey?error=bypass');
  } finally {
    t.close();
  }
});

test('blacklisted HWID cannot start or validate', async () => {
  const t = await boot();
  try {
    await t.req('/api/admin/login', { method: 'POST', body: { password: 'pw' } });
    await t.req('/api/admin/blacklist', { method: 'POST', body: { hwid: HWID, reason: 'abuse' } });
    t.clearCookie();
    const s = await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    assert.equal(s.data.error, 'blacklisted');
  } finally {
    t.close();
  }
});

test('admin premium keys bind to the first device and can be reset', async () => {
  const t = await boot();
  try {
    assert.equal((await t.req('/api/admin/stats')).status, 401);
    assert.equal((await t.req('/api/admin/login', { method: 'POST', body: { password: 'nope' } })).status, 401);
    await t.req('/api/admin/login', { method: 'POST', body: { password: 'pw' } });
    const made = await t.req('/api/admin/keys', { method: 'POST', body: { type: 'premium', durationHours: 48, count: 2 } });
    assert.equal(made.data.keys.length, 2);
    const key = made.data.keys[0];

    assert.equal((await t.req(`/api/v1/key/validate?key=${key}&hwid=DEVICE-ONE-1`)).data.remainingSeconds, 48 * 3600);
    assert.equal((await t.req(`/api/v1/key/validate?key=${key}&hwid=DEVICE-TWO-2`)).data.status, 'hwid_mismatch');
    await t.req(`/api/admin/keys/${key}/reset-hwid`, { method: 'POST', body: {} });
    assert.equal((await t.req(`/api/v1/key/validate?key=${key}&hwid=DEVICE-TWO-2`)).data.valid, true);

    await t.req(`/api/admin/keys/${key}/revoke`, { method: 'POST', body: { revoked: true } });
    assert.equal((await t.req(`/api/v1/key/validate?key=${key}&hwid=DEVICE-TWO-2`)).data.status, 'revoked');

    const lt = await t.req('/api/admin/keys', { method: 'POST', body: { type: 'lifetime' } });
    t.advance(1000 * 24 * 3600 * 1000);
    const v = await t.req(`/api/v1/key/validate?key=${lt.data.keys[0]}&hwid=DEVICE-ONE-1`);
    assert.equal(v.data.valid, true);
    assert.equal(v.data.remainingSeconds, null);
  } finally {
    t.close();
  }
});

test('per-IP daily quota stops key farming', async () => {
  const t = await boot({ MAX_KEYS_PER_IP_PER_DAY: '1' });
  try {
    await runFlow(t);
    t.clearCookie();
    const s = await t.req('/api/flow/start', { method: 'POST', body: { hwid: 'ANOTHER-HWID-0001' } });
    assert.equal(s.status, 429);
    assert.equal(s.data.error, 'quota');
  } finally {
    t.close();
  }
});

test('rejects malformed HWIDs', async () => {
  const t = await boot();
  try {
    const s = await t.req('/api/flow/start', { method: 'POST', body: { hwid: '<script>' } });
    assert.equal(s.data.error, 'bad_hwid');
  } finally {
    t.close();
  }
});

test('supabase adapter calls the waraku_q RPC with the server secret', async () => {
  const calls = [];
  const db = supabaseAdapter({
    url: 'https://abc.supabase.co/',
    apiKey: 'sb_publishable_x',
    secret: 's3cret',
    fetchImpl: async (url, opts) => { calls.push({ url, opts }); return { ok: true, json: async () => [{ n: 1 }] }; },
  });
  assert.deepEqual(await db.q('key_count_ip', ['ip', 5]), [{ n: 1 }]);
  assert.equal(calls[0].url, 'https://abc.supabase.co/rest/v1/rpc/waraku_q');
  assert.equal(calls[0].opts.headers.apikey, 'sb_publishable_x');
  assert.deepEqual(JSON.parse(calls[0].opts.body), { p_secret: 's3cret', p_name: 'key_count_ip', p_args: ['ip', 5] });
});

test('every SQLite statement exists in the Supabase gateway', () => {
  const fs = require('node:fs');
  const sql = fs.readdirSync('supabase/migrations').map((f) => fs.readFileSync(`supabase/migrations/${f}`, 'utf8')).join('\n');
  for (const name of Object.keys(SQLITE_STATEMENTS)) assert.ok(sql.includes(`when '${name}'`), `missing ${name} in gateway`);
});
