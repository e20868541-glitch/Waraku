'use strict';

const express = require('express');
const { createHash } = require('node:crypto');
const { generateKeyString, HOUR, DAY } = require('../lib/keys');
const { randomToken, sign, unsign, parseCookies, cookieHeader, isValidHwid, safeEqual } = require('../lib/security');
const { verifyTurnstile, verifyLinkvertiseHash, linkvertiseUrl } = require('../lib/verify');
const { rateLimit } = require('../lib/rateLimit');
const { wrap } = require('../lib/wrap');

const FLOW_COOKIE = 'wk_flow';
const FLOW_TTL_MS = 30 * 60 * 1000;

function privateFlowResponse(req, res, next) {
  res.set({ 'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer' });
  next();
}

function maskHwid(h) {
  if (!h) return '';
  return h.length <= 10 ? h : `${h.slice(0, 6)}…${h.slice(-4)}`;
}

/**
 * The get-key flow:
 *   stage 0            → Cloudflare Turnstile
 *   stage 1..N         → Linkvertise checkpoints
 *   stage N+1 (done)   → key issued, bound to HWID for KEY_DURATION_HOURS
 */
function keyflowRouter({ db, cfg, keys, content, fetchImpl, now = () => Date.now() }) {
  const r = express.Router();
  const api = express.Router();
  api.use(privateFlowResponse);
  api.use(express.json({ limit: '8kb' }));
  api.use(rateLimit({ windowMs: 60_000, max: 40, name: 'flow' }));

  const getFlow = async (id) => (await db.q('flow_get', [id]))[0] || null;

  async function readFlow(req) {
    const raw = parseCookies(req.headers.cookie)[FLOW_COOKIE];
    const id = unsign(cfg.sessionSecret, raw);
    if (!id) return null;
    const flow = await getFlow(id);
    if (!flow || (!flow.key && Number(flow.created_at) < now() - FLOW_TTL_MS)) return null;
    if (flow.ip_hash !== req.ipHash) return null; // a flow can't hop between networks
    return flow;
  }

  function setFlowCookie(res, id, expiresAt = now() + FLOW_TTL_MS) {
    res.setHeader('Set-Cookie', cookieHeader(FLOW_COOKIE, sign(cfg.sessionSecret, id), {
      maxAgeSec: Math.max(0, Math.ceil((expiresAt - now()) / 1000)),
      secure: cfg.production || cfg.publicUrl.startsWith('https://'),
    }));
  }

  async function stateOf(flow, res) {
    const { checkpoints: total } = await content.settings();
    const base = { ok: true, total, hwid: maskHwid(flow.hwid), siteKey: cfg.turnstileSiteKey };
    if (flow.key) {
      const k = await keys.get(flow.key);
      if (!k || k.revoked || k.type !== 'free' || k.hwid !== flow.hwid
          || Number(k.expires_at) <= now() || await keys.isBlacklisted(flow.hwid)) return null;
      setFlowCookie(res, flow.id, Number(k.expires_at));
      return { ...base, stage: 'done', key: k.key, expiresAt: Number(k.expires_at), checkpoint: total };
    }
    if (flow.stage === 0) return { ...base, stage: 'captcha', checkpoint: 0 };
    return { ...base, stage: 'checkpoint', checkpoint: flow.stage, minSeconds: cfg.linkvertiseMinSeconds };
  }

  // ── JSON API used by /getkey page ───────────────────────────────────
  api.post('/start', wrap(async (req, res) => {
    const hwid = String(req.body?.hwid || '').trim();
    if (!isValidHwid(hwid)) return res.status(400).json({ ok: false, error: 'bad_hwid' });
    if (await keys.isBlacklisted(hwid)) return res.status(403).json({ ok: false, error: 'blacklisted' });
    const st = await content.settings();
    const flow = await readFlow(req);
    if (flow && flow.hwid === hwid) {
      const state = await stateOf(flow, res);
      if (state) return res.json(state.stage === 'done' ? { ...state, reused: true } : state);
    }

    if (!cfg.keyflowAvailable || !st.keysEnabled) return res.status(503).json({ ok: false, error: 'keys_paused' });
    if ((await keys.ipQuotaLeft(req.ipHash, st.maxKeysPerIp)) <= 0) return res.status(429).json({ ok: false, error: 'quota' });
    const id = randomToken(24);
    await db.q('flow_insert', [id, hwid, req.ipHash, now()]);
    setFlowCookie(res, id);
    await keys.track('flow_start');
    res.json(await stateOf(await getFlow(id), res));
  }));

  api.get('/state', wrap(async (req, res) => {
    const flow = await readFlow(req);
    if (!flow) return res.status(404).json({ ok: false, error: 'no_flow' });
    const state = await stateOf(flow, res);
    if (!state) return res.status(404).json({ ok: false, error: 'no_flow' });
    res.json(state);
  }));

  api.post('/captcha', wrap(async (req, res) => {
    const flow = await readFlow(req);
    if (!flow) return res.status(404).json({ ok: false, error: 'no_flow' });
    if (flow.stage !== 0) {
      const state = await stateOf(flow, res);
      if (!state) return res.status(404).json({ ok: false, error: 'no_flow' });
      return res.json(state);
    }
    if (!cfg.keyflowAvailable) return res.status(503).json({ ok: false, error: 'keys_paused' });
    const ok = await verifyTurnstile(cfg, req.body?.token, req.ip, fetchImpl);
    if (!ok) return res.status(400).json({ ok: false, error: 'captcha_failed' });
    if ((await db.q('flow_captcha', [randomToken(18), flow.id])).length) await keys.track('captcha_pass');
    res.json(await stateOf(await getFlow(flow.id), res));
  }));

  // Client asks for the Linkvertise URL right before leaving; that starts the timer.
  api.post('/checkpoint', wrap(async (req, res) => {
    const flow = await readFlow(req);
    if (!flow) return res.status(404).json({ ok: false, error: 'no_flow' });
    const { checkpoints: total } = await content.settings();
    if (flow.stage < 1 || flow.stage > total || flow.key) return res.status(409).json({ ok: false, error: 'wrong_stage' });
    if (!cfg.keyflowAvailable) return res.status(503).json({ ok: false, error: 'keys_paused' });
    const [checkpoint] = await db.q('flow_begin_checkpoint', [now(), flow.id, flow.stage, flow.cp_token]);
    if (!checkpoint) return res.status(409).json({ ok: false, error: 'wrong_stage' });
    res.json({ ok: true, url: linkvertiseUrl(cfg, flow.stage, checkpoint.cp_token) });
  }));

  r.use('/api/flow', api);

  // ── Linkvertise returns here ────────────────────────────────────────
  r.get('/getkey/callback', privateFlowResponse, (req, res, next) => {
    if (req.method !== 'GET') return res.set('Allow', 'GET').sendStatus(405);
    const purpose = `${req.get('Sec-Purpose') || ''} ${req.get('Purpose') || ''}`;
    if (/\bprefetch\b/i.test(purpose)) return res.sendStatus(204);
    next();
  }, rateLimit({ windowMs: 60_000, max: 20, name: 'cb' }), wrap(async (req, res) => {
    const fail = (code) => res.redirect(302, `/getkey?error=${code}`);
    const flow = await readFlow(req);
    if (!flow) return fail('session_expired');
    if (flow.key) return res.redirect(302, '/getkey');
    if (!cfg.keyflowAvailable) return fail('keys_paused');
    const st = await content.settings();
    const total = st.checkpoints;
    if (flow.stage < 1 || flow.stage > total || !flow.cp_started_at) return fail('bypass');

    // Dynamic/dev links carry a one-time token; static links can't, the cookie suffices.
    const usesToken = cfg.linkvertiseDevMode || !!cfg.linkvertiseUserId;
    if (usesToken) {
      if (String(req.query.cp) !== String(flow.stage)) return fail('bypass');
      if (!req.query.t || !safeEqual(req.query.t, flow.cp_token)) return fail('bypass');
    }

    const elapsed = (now() - Number(flow.cp_started_at)) / 1000;
    if (elapsed < cfg.linkvertiseMinSeconds) return fail('too_fast');

    if (!st.keysEnabled) return fail('keys_paused');
    let proof = null;
    if (!cfg.linkvertiseDevMode) {
      if (!(await verifyLinkvertiseHash(cfg, req.query.hash, fetchImpl))) return fail('bypass');
      proof = createHash('sha256').update(req.query.hash).digest('hex');
    }
    const time = now();
    const last = flow.stage === total;
    const [{ status }] = await db.q('flow_complete_checkpoint', [
      flow.id, flow.stage, flow.cp_token, flow.cp_started_at, total, last ? null : randomToken(18),
      last ? generateKeyString(cfg.keyPrefix) : null, time, st.keyHours * HOUR, st.maxKeysPerIp, time - FLOW_TTL_MS, proof,
    ]);
    if (status !== 'ok' && status !== 'stale') return fail(status);
    if (status === 'ok' && last) setFlowCookie(res, flow.id, time + st.keyHours * HOUR);
    res.redirect(302, '/getkey');
  }));

  // ── Simulated Linkvertise page (only without Linkvertise config) ────
  if (cfg.linkvertiseDevMode && !cfg.production) {
    r.get('/getkey/dev-checkpoint', (req, res) => {
      let target;
      try { target = new URL(String(req.query.target || '')); } catch { return res.status(400).send('bad target'); }
      const cp = target.searchParams.get('cp') || '';
      const token = target.searchParams.get('t') || '';
      if (target.origin !== new URL(cfg.publicUrl).origin || target.pathname !== '/getkey/callback'
          || !/^[1-5]$/.test(cp) || !/^[A-Za-z0-9_-]{24}$/.test(token)) return res.status(400).send('bad target');
      const safe = JSON.stringify(`/getkey/callback?cp=${cp}&t=${token}&hash=devhash0000000000`);
      res.type('html').send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Checkpoint</title>
<body style="background:#131417;color:#f2f1ec;font:16px system-ui;display:grid;place-items:center;min-height:100vh;margin:0">
<div style="text-align:center;max-width:420px;padding:24px">
<p style="opacity:.6">Test mode. Linkvertise is not connected yet, so this page stands in for the ad step.</p>
<p id="c" style="font-size:48px;margin:16px 0">${cfg.linkvertiseMinSeconds}</p>
<a id="go" href="#" style="color:#131417;background:#f2f1ec;padding:12px 20px;border-radius:999px;text-decoration:none;visibility:hidden">Continue</a>
</div>
<script nonce="${res.locals.nonce}">let s=${cfg.linkvertiseMinSeconds};const c=document.getElementById('c'),g=document.getElementById('go');g.href=${safe};
const tick=()=>{c.textContent=s;if(s<=0){g.style.visibility='visible';return}s--;setTimeout(tick,1000)};tick();</script>`);
    });
  }

  return r;
}

async function purgeFlows(db, now = Date.now()) {
  await db.q('flow_purge', [now - FLOW_TTL_MS, now]);
  await db.q('purge_proofs', [now - DAY]);
}

module.exports = { keyflowRouter, purgeFlows, FLOW_COOKIE };
