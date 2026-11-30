'use strict';

/**
 * External verifiers. `fetchImpl` is injectable so tests never touch the network.
 */

async function verifyTurnstile(cfg, token, ip, fetchImpl = fetch) {
  if (typeof token !== 'string' || !token || token.length > 2048) return false;
  const body = new URLSearchParams({ secret: cfg.turnstileSecret, response: token });
  if (ip) body.set('remoteip', ip);
  try {
    const res = await fetchImpl('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body,
      signal: AbortSignal.timeout(8000),
    });
    const data = await res.json();
    return data.success === true;
  } catch {
    return false;
  }
}

/**
 * Linkvertise Anti-Bypassing API. Linkvertise appends ?hash=… to the target
 * URL; each hash is valid once and only for a real visit through the ad page.
 */
async function verifyLinkvertiseHash(cfg, hash, fetchImpl = fetch) {
  if (!cfg.linkvertiseApiToken) return false;
  if (typeof hash !== 'string' || !/^[A-Za-z0-9]{16,128}$/.test(hash)) return false;
  const url = `https://publisher.linkvertise.com/api/v1/anti_bypassing?token=${encodeURIComponent(cfg.linkvertiseApiToken)}&hash=${encodeURIComponent(hash)}`;
  try {
    const res = await fetchImpl(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(8000) });
    if (!res.ok) return false;
    const text = (await res.text()).trim();
    if (text.toLowerCase() === 'true') return true;
    return JSON.parse(text)?.status === true;
  } catch {
    return false;
  }
}

/** Build the outbound Linkvertise URL for checkpoint `n` (1-based). */
function linkvertiseUrl(cfg, n, cpToken) {
  const target = `${cfg.publicUrl}/getkey/callback?cp=${n}&t=${encodeURIComponent(cpToken)}`;
  if (cfg.linkvertiseDevMode) {
    return `/getkey/dev-checkpoint?target=${encodeURIComponent(target)}`;
  }
  if (cfg.linkvertiseUserId) {
    // Linkvertise "dynamic link": target is base64 of the URL.
    const r = Buffer.from(encodeURI(target)).toString('base64');
    const rnd = Math.floor(Math.random() * 1000);
    return `https://link-to.net/${cfg.linkvertiseUserId}/${rnd}/dynamic?r=${r}`;
  }
  // Static link: target is fixed, session cookie carries the state.
  return cfg.linkvertiseLinks[n - 1];
}

module.exports = { verifyTurnstile, verifyLinkvertiseHash, linkvertiseUrl };
