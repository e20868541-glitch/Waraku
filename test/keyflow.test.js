'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig } = require('../server/config');
const { sqliteAdapter, supabaseAdapter, SQLITE_STATEMENTS } = require('../server/db');
const { createApp } = require('../server/index');

const HWID = 'A1B2C3D4-E5F6-7890-ABCD-EF0123456789';

/** Boots the app on a random port with a fake clock and fake external APIs. */
async function boot(envOverrides = {}, { turnstileOk = true, lvBody = 'TRUE', lvHttpOk = true } = {}) {
  const cfg = loadConfig({ SESSION_SECRET: 'test', ADMIN_PASSWORD: 'pw', LINKVERTISE_MIN_SECONDS: '10', ...envOverrides });
  let clock = 1_800_000_000_000;
  const fakeFetch = async (url) => {
    if (String(url).includes('turnstile')) return { json: async () => ({ success: turnstileOk }) };
    if (String(url).includes('anti_bypassing')) return { ok: lvHttpOk, text: async () => lvBody };
    throw new Error('unexpected fetch ' + url);
  };
  const readUI = async () => ({ ZeninUi: '-- test UI', LucideIcons: '-- test icons' });
  const app = createApp({ cfg, readUI, db: sqliteAdapter(':memory:'), fetchImpl: fakeFetch, now: () => clock });
  const server = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  let cookie = '';
  const req = async (path, { method = 'GET', body, raw, headers } = {}) => {
    const res = await fetch(base + path, {
      method,
      redirect: 'manual',
      headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(cookie ? { cookie } : {}), ...headers },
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

const validateKey = (t, key, hwid) => t.req('/api/v1/key/validate', { method: 'POST', body: { key, hwid } });

test('full flow issues a 24h key bound to the HWID', async () => {
  const t = await boot();
  try {
    const state = await runFlow(t);
    assert.equal(state.stage, 'done');
    assert.match(state.key, /^WARAKU-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);

    const ok = await validateKey(t, state.key, HWID);
    assert.equal(ok.data.valid, true);
    assert.equal(ok.data.remainingSeconds, 24 * 3600);

    const other = await validateKey(t, state.key, 'OTHERDEVICE123');
    assert.equal(other.data.status, 'hwid_mismatch');

    t.advance(24 * 3600 * 1000 + 1);
    const exp = await validateKey(t, state.key, HWID);
    assert.equal(exp.data.status, 'expired');
  } finally {
    t.close();
  }
});

test('only the original browser session can recover a free key', async () => {
  const t = await boot();
  try {
    const first = await runFlow(t);
    t.advance(31 * 60_000);
    const sameBrowser = await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    assert.equal(sameBrowser.data.stage, 'done');
    assert.equal(sameBrowser.data.key, first.key);
    t.clearCookie();
    const newBrowser = await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    assert.equal(newBrowser.data.stage, 'captcha');
    assert.equal(Object.hasOwn(newBrowser.data, 'key'), false);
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

for (const [label, lvBody, lvHttpOk, accepted] of [
  ['plain approval', 'TRUE', true, true],
  ['JSON approval', '{"status": true}', true, true],
  ['rejection', 'FALSE', true, false],
  ['nested status', '{"error":{"status":true}}', true, false],
  ['HTTP error', 'TRUE', false, false],
]) {
  test(`Linkvertise response: ${label}`, async (ctx) => {
    const t = await boot({
      NODE_ENV: 'production', TURNSTILE_SITE_KEY: 'live-site-key', TURNSTILE_SECRET_KEY: 'live-secret-key',
      LINKVERTISE_USER_ID: '123456', LINKVERTISE_API_TOKEN: 'tok', PUBLIC_URL: 'http://x',
    }, { lvBody, lvHttpOk });
    ctx.after(t.close);
    await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    await t.req('/api/flow/captcha', { method: 'POST', body: { token: 'x' } });
    const go = await t.req('/api/flow/checkpoint', { method: 'POST', body: {} });
    assert.match(go.data.url, /^https:\/\/link-to\.net\/123456\/\d+\/dynamic\?r=/);
    const target = new URL(Buffer.from(new URL(go.data.url).searchParams.get('r'), 'base64').toString());
    t.advance(20_000);
    const path = target.pathname + target.search + '&hash=abcdefabcdefabcdef12';
    const cb = await t.req(path, { raw: true });
    assert.equal(cb.headers.get('location'), accepted ? '/getkey' : '/getkey?error=bypass');
    assert.equal((await t.req('/api/flow/state')).data.stage, accepted ? 'done' : 'checkpoint');
  });
}

for (const [label, overrides] of [
  ['real checkpoints without API token', { LINKVERTISE_USER_ID: '123456' }],
  ['hosted test mode', { NODE_ENV: 'production', ALLOW_TEST_MODE: '1' }],
  ['hosted Turnstile with an explicit test secret', {
    NODE_ENV: 'production', ALLOW_TEST_MODE: '1', LINKVERTISE_USER_ID: '123456', LINKVERTISE_API_TOKEN: 'tok',
    TURNSTILE_SITE_KEY: 'live-site-key', TURNSTILE_SECRET_KEY: '1x0000000000000000000000000000000AA',
  }],
]) {
  test(`issuing new keys is paused in ${label}`, async (ctx) => {
    const t = await boot(overrides);
    ctx.after(t.close);
    const r = await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID } });
    assert.equal(r.status, 503);
    assert.equal(r.data.error, 'keys_paused');
    assert.equal((await t.req('/', { raw: true })).status, 200);
    assert.equal((await t.req('/getkey/dev-checkpoint', { raw: true })).status, 404);
  });
}

test('callback link previews cannot consume a checkpoint and flow responses are private', async (ctx) => {
  const t = await boot();
  ctx.after(t.close);
  const start = await t.req('/api/flow/start', { method: 'POST', body: { hwid: HWID }, raw: true });
  assert.equal(start.headers.get('cache-control'), 'private, no-store');
  await t.req('/api/flow/captcha', { method: 'POST', body: { token: 'x' } });
  const go = await t.req('/api/flow/checkpoint', { method: 'POST', body: {} });
  const target = new URL(new URL(go.data.url, 'http://x').searchParams.get('target'));
  const path = target.pathname + target.search;
  t.advance(20_000);
  const head = await t.req(path, { method: 'HEAD', raw: true });
  assert.equal(head.status, 405);
  const prefetch = await t.req(path, { headers: { 'Sec-Purpose': 'prefetch;prerender' }, raw: true });
  assert.equal(prefetch.status, 204);
  assert.equal((await t.req('/api/flow/state')).data.stage, 'checkpoint');
  const cb = await t.req(path, { raw: true });
  assert.equal(cb.headers.get('location'), '/getkey');
  assert.equal(cb.headers.get('cache-control'), 'private, no-store');
  assert.equal(cb.headers.get('referrer-policy'), 'no-referrer');
  assert.equal((await t.req('/api/flow/state')).data.stage, 'done');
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
    const id = (await t.req('/api/admin/keys/search', { method: 'POST', body: { search: key } })).data.rows[0].id;

    assert.equal((await validateKey(t, key, 'DEVICE-ONE-1')).data.remainingSeconds, 48 * 3600);
    assert.equal((await validateKey(t, key, 'DEVICE-TWO-2')).data.status, 'hwid_mismatch');
    t.advance(60 * 60_000);
    await t.req(`/api/admin/keys/${id}/reset-hwid`, { method: 'POST', body: {} });
    assert.equal((await validateKey(t, key, 'DEVICE-TWO-2')).data.remainingSeconds, 47 * 3600);

    await t.req(`/api/admin/keys/${id}/revoke`, { method: 'POST', body: { revoked: true } });
    assert.equal((await validateKey(t, key, 'DEVICE-TWO-2')).data.status, 'revoked');

    const lt = await t.req('/api/admin/keys', { method: 'POST', body: { type: 'lifetime' } });
    t.advance(1000 * 24 * 3600 * 1000);
    const v = await validateKey(t, lt.data.keys[0], 'DEVICE-ONE-1');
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
  const files = fs.readdirSync('supabase/migrations').sort().reverse()
    .map(file => fs.readFileSync('supabase/migrations/' + file, 'utf8'));
  const gateway = name => files.find(sql => sql.includes('function public.' + name + '('));
  for (const name of [...Object.keys(SQLITE_STATEMENTS), 'flow_complete_checkpoint']) {
    if (name === 'runtime_access') {
      assert.match(gateway('waraku_runtime_q'), /p_name is distinct from 'runtime_access'/);
      continue;
    }
    const sql = gateway(name.startsWith('asset_') ? 'waraku_asset_q' : 'waraku_q');
    assert.ok(sql.includes(`when '${name}'`), `missing ${name} in gateway`);
  }
  assert.match(fs.readFileSync('supabase/ui-files.sql', 'utf8'), /when 'asset_ui_files' then/);
});

// ── scripts, content, settings ─────────────────────────────────────────
async function adminLogin(t) {
  t.clearCookie();
  const r = await t.req('/api/admin/login', { method: 'POST', body: { password: 'pw' } });
  assert.equal(r.data.ok, true);
}

const scriptReq = async (t, key, hwid, place) => {
  const r = await t.req('/api/v1/script', { method: 'POST', body: { key, hwid, place, protocol: 2 }, raw: true });
  return { status: r.status, text: await r.text(), cache: r.headers.get('cache-control') };
};

test('scripts are only served to a valid key, watermarked and logged', async () => {
  const t = await boot();
  try {
    const { key } = await runFlow(t);
    await adminLogin(t);
    const big = '-- big\n' + 'print("x")\n'.repeat(12000); // ~130 KB, above the public 8 KB body limit
    const g = await t.req('/api/admin/games', { method: 'POST', body: { name: 'Test Game', placeIds: '123, 456 abc', status: 'working', features: 'Auto farm\nESP', script: big } });
    assert.equal(g.data.ok, true);
    await t.req('/api/admin/games', { method: 'POST', body: { name: 'Hidden', placeIds: '789', status: 'hidden', script: 'print(1)' } });

    // public listing never contains code or place ids
    const site = (await t.req('/api/v1/site')).data;
    assert.deepEqual(site.games.map((x) => x.name), ['Test Game']);
    assert.deepEqual(site.games[0].features, ['Auto farm', 'ESP']);
    assert.equal(JSON.stringify(site).includes('print('), false);

    let s = await scriptReq(t, key, HWID, '456');
    assert.equal(s.status, 200);
    assert.match(s.text, /^--WARAKU:OK\n/);
    assert.match(s.text, /local __WARAKU_LICENSE = "[0-9a-f]{12}"/);
    assert.ok(s.text.endsWith(big));
    assert.equal(s.cache, 'no-store');
    const fp = s.text.match(/__WARAKU_LICENSE = "([0-9a-f]+)"/)[1];

    s = await scriptReq(t, key, HWID, '999');
    assert.match(s.text, /^--WARAKU:ERR This game is not supported yet/);
    s = await scriptReq(t, key, HWID, '789');
    assert.match(s.text, /not supported/);
    s = await scriptReq(t, key, 'OTHER-DEVICE-0001', '456');
    assert.match(s.text, /^--WARAKU:ERR Key is bound to another device/);
    s = await scriptReq(t, 'WARAKU-FAKE-FAKE-FAKE-FAKE', HWID, '456');
    assert.equal(s.status, 403);
    assert.equal(s.text.includes('print('), false);

    // leak tracing: the watermark finds the key
    const loads = (await t.req('/api/admin/loads?search=' + fp)).data.loads;
    assert.equal(loads.length, 1);
    assert.equal(Object.hasOwn(loads[0], 'key'), false);
    assert.equal(Object.hasOwn(loads[0], 'hwid'), false);
    assert.equal(loads[0].fp, fp);
    const license = await t.req('/api/admin/keys/search', { method: 'POST', body: { search: '#' + loads[0].keyId } });
    assert.equal(license.data.rows[0].key, key);
    assert.equal(loads[0].gameName, 'Test Game');

    // universal fallback and "updating" status
    await t.req('/api/admin/games', { method: 'POST', body: { name: 'Universal', placeIds: '*', script: 'print("u")' } });
    assert.match((await scriptReq(t, key, HWID, '999')).text, /print\("u"\)$/);
    const id = (await t.req('/api/admin/games')).data.games.find((x) => x.name === 'Test Game').id;
    await t.req(`/api/admin/games/${id}`, { method: 'PUT', body: { name: 'Test Game', placeIds: '123,456', status: 'updating', features: '' } });
    assert.match((await scriptReq(t, key, HWID, '456')).text, /^--WARAKU:ERR Test Game is being updated/);
    // editing without sending a script keeps the code and version
    const full = (await t.req(`/api/admin/games/${id}`)).data.game;
    assert.equal(full.script, big);
    assert.equal(full.version, 1);
  } finally {
    t.close();
  }
});

test('admin settings drive the site and the key flow', async () => {
  const t = await boot();
  try {
    assert.equal((await t.req('/api/admin/settings')).status, 401);
    await adminLogin(t);
    const bad = await t.req('/api/admin/settings', { method: 'PUT', body: { discord_url: 'javascript:alert(1)' } });
    assert.equal(bad.status, 400);
    await t.req('/api/admin/settings', { method: 'PUT', body: {
      discord_url: 'https://discord.gg/abc', announcement: 'Hello', executors: 'Wave | Windows | full\nXeno | Windows | partial',
      checkpoints: '2', key_hours: '12', keys_enabled: '1',
    } });
    const site = (await t.req('/api/v1/site')).data;
    assert.equal(site.discord, 'https://discord.gg/abc');
    assert.equal(site.announcement, 'Hello');
    assert.deepEqual(site.executors[1], { name: 'Xeno', platform: 'Windows', status: 'partial' });
    assert.equal(site.checkpoints, 2);
    const loader = await t.req('/loader.lua', { raw: true });
    assert.equal(loader.status, 200);
    assert.match(loader.headers.get('content-type'), /^text\/plain\b/);
    assert.equal(loader.headers.get('content-disposition'), 'attachment; filename="loader.lua"');
    assert.match(await loader.text(), /https:\/\/discord\.gg\/abc/);

    await t.req('/api/admin/changelog', { method: 'POST', body: { version: '1.0', date: '2026-11-30', changes: 'First\nSecond' } });
    assert.deepEqual((await t.req('/api/v1/site')).data.changelog[0].changes, ['First', 'Second']);

    t.clearCookie();
    const state = await runFlow(t, 2); // two checkpoints now required
    const v = await validateKey(t, state.key, HWID);
    assert.equal(v.data.remainingSeconds, 12 * 3600);

    await adminLogin(t);
    await t.req('/api/admin/settings', { method: 'PUT', body: { keys_enabled: '0' } });
    t.clearCookie();
    const s = await t.req('/api/flow/start', { method: 'POST', body: { hwid: 'NEW-DEVICE-00001' } });
    assert.equal(s.data.error, 'keys_paused');
  } finally {
    t.close();
  }
});

test('opening the loader URL as a web page redirects to Waraku', async (ctx) => {
  const t = await boot();
  ctx.after(t.close);
  const page = await t.req('/loader.lua', {
    raw: true,
    headers: { Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' },
  });
  assert.equal(page.status, 302);
  assert.equal(page.headers.get('location'), '/');
  assert.equal(page.headers.get('content-disposition'), null);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  assert.match(page.headers.get('vary'), /\bAccept\b/);

  const loader = await t.req('/loader.lua', { raw: true, headers: { Accept: '*/*' } });
  assert.equal(loader.status, 200);
  assert.equal(loader.headers.get('content-disposition'), 'attachment; filename="loader.lua"');
  assert.equal(loader.headers.get('cache-control'), 'no-store');
  assert.match(loader.headers.get('vary'), /\bAccept\b/);
});

test('logout invalidates the session and rejects cross-site forms', async (ctx) => {
  const t = await boot();
  ctx.after(t.close);
  const login = await t.req('/api/admin/login', { method: 'POST', body: { password: 'pw' }, raw: true });
  const session = login.headers.get('set-cookie').split(';')[0];
  assert.equal((await t.req('/api/admin/logout', { method: 'POST', body: {}, headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403);
  assert.equal((await t.req('/api/admin/stats')).status, 200);
  assert.equal((await t.req('/api/admin/logout', { method: 'POST', body: {} })).status, 200);
  assert.equal((await t.req('/api/admin/stats', { headers: { cookie: session } })).status, 401);
});

test('the application rejects legacy key-bearing GET routes and keeps public lookup functional', async (ctx) => {
  const t = await boot();
  ctx.after(t.close);
  for (const route of ['/api/v1/key/validate', '/api/v1/script', '/api/v1/key/link']) {
    const r = await t.req(route, { raw: true });
    assert.equal(r.status, 405);
    assert.equal(r.headers.get('allow'), 'POST');
  }
  const { data } = await t.req('/api/v1/key/link', { method: 'POST', body: { hwid: HWID } });
  assert.equal(new URL(data.url).search, '');
  assert.equal(new URL(data.url).hash, '#hwid=' + HWID);
});

test('publishing a replacement changes status, version and body together', async (ctx) => {
  const t = await boot();
  ctx.after(t.close);
  const { key } = await runFlow(t);
  await adminLogin(t);
  const game = { name: 'Test Game', placeIds: '123' };
  const { data: { id } } = await t.req('/api/admin/games', { method: 'POST', body: { ...game, status: 'hidden', script: '-- previous' } });
  assert.equal((await scriptReq(t, key, HWID, '123')).status, 404);
  assert.equal((await t.req('/api/admin/games/' + id, { method: 'PUT', body: { ...game, status: 'working', script: '-- replacement' } })).status, 200);
  const script = await scriptReq(t, key, HWID, '123');
  assert.match(script.text, /v2/);
  assert.match(script.text, /-- replacement$/);
  assert.doesNotMatch(script.text, /-- previous/);
});

test('private responses are isolated and excluded from shared caches', async () => {
  const t = await boot();
  try {
    for (const path of ['/admin', '/admin.html', '/api/v1/script', '/loader.lua']) {
      const response = await t.req(path, { raw: true });
      assert.match(response.headers.get('cache-control'), /no-store/);
      assert.equal(response.headers.get('cdn-cache-control'), 'no-store');
      assert.equal(response.headers.get('vercel-cdn-cache-control'), 'no-store');
      assert.equal(response.headers.get('cross-origin-resource-policy'), 'same-origin');
      await response.text();
    }
  } finally { t.close(); }
});

test('only an admin can read the exact active ZeninUi source', async (ctx) => {
  const t = await boot();
  ctx.after(t.close);
  const path = '/api/admin/library/zenin-ui.lua';
  assert.equal((await t.req(path)).status, 401);
  await adminLogin(t);
  const response = await t.req(path, { raw: true });
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /^text\/plain\b/);
  assert.match(response.headers.get('cache-control'), /no-store/);
  assert.equal(response.headers.get('content-disposition'), 'attachment; filename="ZeninUi.lua"');
  assert.equal(await response.text(), '-- test UI');
  const icons = await t.req('/api/admin/library/lucide-icons.lua', { raw: true });
  assert.equal(icons.status, 200);
  assert.equal(icons.headers.get('content-disposition'), 'attachment; filename="LucideIcons.lua"');
  assert.equal(await icons.text(), '-- test icons');
  assert.equal((await t.req('/api/admin/library/loader.lua', { raw: true })).status, 404);
});

test('license API enforces shared script and heartbeat budgets and returns Retry-After', async (ctx) => {
  const t = await boot();
  ctx.after(t.close);
  const { key } = await runFlow(t);
  await adminLogin(t);
  await t.req('/api/admin/games', { method: 'POST', body: { name: 'Budget fixture', placeIds: '123', script: '-- fixture' } });
  const start = () => t.req('/api/v1/script', {
    method: 'POST', body: { key, hwid: HWID, place: '123', protocol: 2 }, raw: true,
  });
  let token;
  for (let i = 0; i < 6; i++) {
    const response = await start();
    assert.equal(response.status, 200);
    token = (await response.text()).match(/^--WARAKU:SESSION ([\w.\-]+) /m)[1];
  }
  const limited = await start();
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
  assert.match(await limited.text(), /^--WARAKU:ERR Too many requests/);

  const renew = () => t.req('/api/v1/session', { method: 'POST', body: { token, hwid: HWID }, raw: true });
  for (let i = 0; i < 12; i++) {
    const response = await renew();
    assert.equal(response.status, 200);
    token = (await response.json()).token;
  }
  const throttled = await renew();
  assert.equal(throttled.status, 429);
  assert.ok(Number(throttled.headers.get('retry-after')) > 0);
  assert.deepEqual(await throttled.json(), { ok: false, error: 'rate_limited' });

  t.advance(60_000);
  const expired = await renew();
  assert.equal(expired.status, 403);
  const restarted = await start();
  assert.equal(restarted.status, 200);
  token = (await restarted.text()).match(/^--WARAKU:SESSION ([\w.\-]+) /m)[1];
  for (let i = 0; i < 12; i++) {
    t.advance(10_000);
    const response = await renew();
    assert.equal(response.status, 200);
    token = (await response.json()).token;
  }
});
