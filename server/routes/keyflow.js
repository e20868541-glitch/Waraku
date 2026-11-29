'use strict';

const express = require('express');
const { randomToken, sign, unsign, parseCookies, cookieHeader, isValidHwid, safeEqual } = require('../lib/security');
const { verifyTurnstile, verifyLinkvertiseHash, linkvertiseUrl } = require('../lib/verify');
const { rateLimit } = require('../lib/rateLimit');

const FLOW_COOKIE = 'wk_flow';
const FLOW_TTL_MS = 30 * 60 * 1000;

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
function keyflowRouter({ db, cfg, keys, fetchImpl, now = () => Date.now() }) {
  const r = express.Router();
  const api = express.Router();
  api.use(express.json({ limit: '8kb' }));
  api.use(rateLimit({ windowMs: 60_000, max: 40, name: 'flow' }));

  const q = {
    get: db.prepare('SELECT * FROM flows WHERE id = ?'),
    insert: db.prepare('INSERT INTO flows (id, hwid, ip_hash, stage, created_at) VALUES (?, ?, ?, 0, ?)'),
    advance: db.prepare('UPDATE flows SET stage = ?, cp_token = ?, cp_started_at = NULL WHERE id = ?'),
    startCp: db.prepare('UPDATE flows SET cp_started_at = ? WHERE id = ?'),
    finish: db.prepare('UPDATE flows SET stage = ?, key = ?, cp_token = NULL WHERE id = ?'),
    purge: db.prepare('DELETE FROM flows WHERE created_at < ?'),
  };

  const total = cfg.checkpoints;

  function readFlow(req) {
    const raw = parseCookies(req.headers.cookie)[FLOW_COOKIE];
    const id = unsign(cfg.sessionSecret, raw);
    if (!id) return null;
    const flow = q.get.get(id);
    if (!flow || flow.created_at < now() - FLOW_TTL_MS) return null;
    if (flow.ip_hash !== req.ipHash) return null; // a flow can't hop between networks
    return flow;
  }

  function setFlowCookie(res, id) {
    res.setHeader('Set-Cookie', cookieHeader(FLOW_COOKIE, sign(cfg.sessionSecret, id), {
      maxAgeSec: FLOW_TTL_MS / 1000,
      secure: cfg.publicUrl.startsWith('https://'),
    }));
  }

  function stateOf(flow) {
    const base = { ok: true, total, hwid: maskHwid(flow.hwid), siteKey: cfg.turnstileSiteKey };
    if (flow.key) {
      const k = keys.get(flow.key);
      return { ...base, stage: 'done', key: k.key, expiresAt: k.expires_at, checkpoint: total };
    }
    if (flow.stage === 0) return { ...base, stage: 'captcha', checkpoint: 0 };
    return { ...base, stage: 'checkpoint', checkpoint: flow.stage, minSeconds: cfg.linkvertiseMinSeconds };
  }

  function issueOrQuota(flow) {
    if (keys.ipQuotaLeft(flow.ip_hash) <= 0) return { error: 'quota' };
    const k = keys.issueFreeKey(flow.hwid, flow.ip_hash);
    q.finish.run(total + 1, k.key, flow.id);
    return { key: k };
  }

  // ── JSON API used by /getkey page ───────────────────────────────────
  api.post('/start', (req, res) => {
    const hwid = String(req.body?.hwid || '').trim();
    if (!isValidHwid(hwid)) return res.status(400).json({ ok: false, error: 'bad_hwid' });
    if (keys.isBlacklisted(hwid)) return res.status(403).json({ ok: false, error: 'blacklisted' });

    const existing = keys.findActiveFreeKey(hwid);
    if (existing) {
      return res.json({ ok: true, stage: 'done', total, key: existing.key, expiresAt: existing.expires_at, hwid: maskHwid(hwid), reused: true });
    }

    let flow = readFlow(req);
    if (!flow || flow.hwid !== hwid || flow.key) {
      if (keys.ipQuotaLeft(req.ipHash) <= 0) return res.status(429).json({ ok: false, error: 'quota' });
      const id = randomToken(24);
      q.insert.run(id, hwid, req.ipHash, now());
      setFlowCookie(res, id);
      keys.track('flow_start');
      flow = q.get.get(id);
    }
    res.json(stateOf(flow));
  });

  api.get('/state', (req, res) => {
    const flow = readFlow(req);
    if (!flow) return res.status(404).json({ ok: false, error: 'no_flow' });
    res.json(stateOf(flow));
  });

  api.post('/captcha', async (req, res) => {
    const flow = readFlow(req);
    if (!flow) return res.status(404).json({ ok: false, error: 'no_flow' });
    if (flow.stage !== 0) return res.json(stateOf(flow));
    const ok = await verifyTurnstile(cfg, req.body?.token, req.ip, fetchImpl);
    if (!ok) return res.status(400).json({ ok: false, error: 'captcha_failed' });
    q.advance.run(1, randomToken(18), flow.id);
    keys.track('captcha_pass');
    res.json(stateOf(q.get.get(flow.id)));
  });

  // Client asks for the Linkvertise URL right before leaving; that starts the timer.
  api.post('/checkpoint', (req, res) => {
    const flow = readFlow(req);
    if (!flow) return res.status(404).json({ ok: false, error: 'no_flow' });
    if (flow.stage < 1 || flow.stage > total || flow.key) return res.status(409).json({ ok: false, error: 'wrong_stage' });
    q.startCp.run(now(), flow.id);
    res.json({ ok: true, url: linkvertiseUrl(cfg, flow.stage, flow.cp_token) });
  });

  r.use('/api/flow', api);

  // ── Linkvertise returns here ────────────────────────────────────────
  r.get('/getkey/callback', rateLimit({ windowMs: 60_000, max: 20, name: 'cb' }), async (req, res) => {
    const fail = (code) => res.redirect(302, `/getkey?error=${code}`);
    const flow = readFlow(req);
    if (!flow) return fail('session_expired');
    if (flow.key) return res.redirect(302, '/getkey');
    if (flow.stage < 1 || flow.stage > total || !flow.cp_started_at) return fail('bypass');

    // Dynamic/dev links carry a one-time token; static links can't, the cookie suffices.
    const usesToken = cfg.linkvertiseDevMode || !!cfg.linkvertiseUserId;
    if (usesToken) {
      if (String(req.query.cp) !== String(flow.stage)) return fail('bypass');
      if (!req.query.t || !safeEqual(req.query.t, flow.cp_token)) return fail('bypass');
    }

    const elapsed = (now() - flow.cp_started_at) / 1000;
    if (elapsed < cfg.linkvertiseMinSeconds) return fail('too_fast');

    if (!cfg.linkvertiseDevMode) {
      const ok = await verifyLinkvertiseHash(cfg, req.query.hash, fetchImpl);
      if (!ok) return fail('bypass');
    }

    keys.track('checkpoint_pass');
    if (flow.stage < total) {
      q.advance.run(flow.stage + 1, randomToken(18), flow.id);
      return res.redirect(302, '/getkey');
    }
    const out = issueOrQuota(flow);
    if (out.error) return fail(out.error);
    res.redirect(302, '/getkey');
  });

  // ── Simulated Linkvertise page (only without Linkvertise config) ────
  if (cfg.linkvertiseDevMode) {
    r.get('/getkey/dev-checkpoint', (req, res) => {
      const target = String(req.query.target || '');
      if (!target.startsWith(cfg.publicUrl + '/getkey/callback')) return res.status(400).send('bad target');
      const safe = JSON.stringify(target.slice(cfg.publicUrl.length) + '&hash=devhash0000000000');
      res.type('html').send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dev checkpoint</title>
<body style="background:#141518;color:#f2f2ee;font:16px system-ui;display:grid;place-items:center;min-height:100vh;margin:0">
<div style="text-align:center;max-width:420px;padding:24px">
<p style="opacity:.6">Development mode. Linkvertise is not configured, so this page stands in for the ad step.</p>
<p id="c" style="font-size:48px;margin:16px 0">${cfg.linkvertiseMinSeconds}</p>
<a id="go" href="#" style="color:#141518;background:#f2f2ee;padding:12px 20px;border-radius:999px;text-decoration:none;visibility:hidden">Continue</a>
</div>
<script nonce="${res.locals.nonce}">let s=${cfg.linkvertiseMinSeconds};const c=document.getElementById('c'),g=document.getElementById('go');g.href=${safe};
const tick=()=>{c.textContent=s;if(s<=0){g.style.visibility='visible';return}s--;setTimeout(tick,1000)};tick();</script>`);
    });
  }

  const purge = setInterval(() => q.purge.run(now() - FLOW_TTL_MS), 5 * 60 * 1000);
  purge.unref();

  return r;
}

module.exports = { keyflowRouter, FLOW_COOKIE };
