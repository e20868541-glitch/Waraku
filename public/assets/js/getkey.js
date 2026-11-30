(function () {
  'use strict';
  const { t, onLang, toast, copy } = window.WK;
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  let state = null;        // last server state
  let errorCode = null;    // from ?error= or API
  let timer = null;
  let tsWidget = null;
  let loadstring = '';

  async function api(path, body) {
    let res;
    try {
      res = await fetch(path, body === undefined
        ? { credentials: 'same-origin' }
        : { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    } catch {
      return { ok: false, error: 'network' };
    }
    try {
      return await res.json();
    } catch {
      return { ok: false, error: 'generic' };
    }
  }

  function showError() {
    const el = $('#gk-error');
    if (!errorCode) { el.hidden = true; return; }
    const msg = t(`err.${errorCode}`);
    el.textContent = msg.startsWith('err.') ? t('err.generic') : msg;
    el.hidden = false;
  }

  function renderRail() {
    const rail = $('#rail');
    if (!state || state.stage === 'nohwid') { rail.hidden = true; return; }
    rail.hidden = false;
    const steps = [t('gk.step.captcha')];
    for (let i = 1; i <= state.total; i++) steps.push(state.total === 1 ? 'Linkvertise' : t('gk.step.cp', { n: i }));
    steps.push(t('gk.step.key'));
    const current = state.stage === 'captcha' ? 0 : state.stage === 'checkpoint' ? state.checkpoint : steps.length - 1;
    rail.innerHTML = steps.map((s, i) => {
      const cls = i < current || state.stage === 'done' ? 'done' : i === current ? 'current' : '';
      return `<li class="${cls}"${i === current ? ' aria-current="step"' : ''}><div class="bar"><i></i></div><span>${esc(s)}</span></li>`;
    }).join('');
  }

  function renderDevice() {
    const el = $('#gk-device');
    if (state && state.hwid) {
      el.textContent = `${t('gk.device')}: ${state.hwid}`;
      el.hidden = false;
    } else {
      el.hidden = true;
    }
  }

  function fmtLeft(ms) {
    if (ms <= 0) return '00:00:00';
    const s = Math.floor(ms / 1000);
    const p = (n) => String(n).padStart(2, '0');
    return `${p(Math.floor(s / 3600))}:${p(Math.floor((s % 3600) / 60))}:${p(s % 60)}`;
  }

  function loadTurnstile() {
    return new Promise((resolve) => {
      if (window.turnstile) return resolve();
      const s = document.createElement('script');
      s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      s.async = true;
      s.onload = () => resolve();
      s.onerror = () => { errorCode = 'network'; showError(); };
      document.head.appendChild(s);
    });
  }

  async function mountCaptcha() {
    await loadTurnstile();
    const box = $('#ts');
    if (!box || !window.turnstile) return;
    if (tsWidget !== null) { try { window.turnstile.remove(tsWidget); } catch { /* gone */ } }
    tsWidget = window.turnstile.render(box, {
      sitekey: state.siteKey,
      theme: 'dark',
      language: window.WK.lang,
      callback: async (token) => {
        $('#ts-status').textContent = t('gk.captcha.verifying');
        const r = await api('/api/flow/captcha', { token });
        if (r.ok) {
          errorCode = null;
          state = r;
          render();
        } else {
          errorCode = r.error || 'captcha_failed';
          showError();
          $('#ts-status').textContent = '';
          try { window.turnstile.reset(tsWidget); } catch { /* ignore */ }
        }
      },
      'error-callback': () => { errorCode = 'captcha_failed'; showError(); },
    });
  }

  function renderPanel() {
    const p = $('#panel');
    clearInterval(timer);
    p.classList.remove('is-done');

    if (state.stage === 'nohwid') {
      p.innerHTML = `
        <h2>${esc(t('gk.nohwid.t'))}</h2>
        <p class="desc">${esc(t('gk.nohwid.d'))}</p>
        ${loadstring ? `<div><p class="hint">${esc(t('gk.loader'))}</p>
        <div class="loader-snippet"><code>${esc(loadstring)}</code><button type="button" id="copy-ls">${esc(t('hero.copy'))}</button></div></div>` : ''}
        <div class="panel-actions"><a class="btn" href="/">${esc(t('gk.home'))}</a></div>`;
      const b = $('#copy-ls');
      if (b) b.onclick = async () => { if (await copy(loadstring)) toast(t('hero.copied')); };
      return;
    }

    if (state.stage === 'captcha') {
      p.innerHTML = `
        <h2>${esc(t('gk.captcha.t'))}</h2>
        <p class="desc">${esc(t('gk.captcha.d'))}</p>
        <div class="ts-box" id="ts"></div>
        <p class="hint" id="ts-status"></p>`;
      tsWidget = null;
      mountCaptcha();
      return;
    }

    if (state.stage === 'checkpoint') {
      const n = state.checkpoint;
      p.innerHTML = `
        <h2>${esc(t('gk.cp.t', { n, total: state.total }))}</h2>
        <p class="desc">${esc(t('gk.cp.d'))}</p>
        <div class="panel-actions"><button class="btn btn-primary" id="go" type="button">${esc(t('gk.cp.go', { n }))}</button></div>`;
      $('#go').onclick = async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true;
        btn.textContent = t('gk.cp.leaving');
        const r = await api('/api/flow/checkpoint', {});
        if (r.ok && r.url) {
          window.location.href = r.url;
        } else {
          errorCode = r.error || 'generic';
          showError();
          btn.disabled = false;
          btn.textContent = t('gk.cp.go', { n });
        }
      };
      return;
    }

    // done
    p.classList.add('is-done');
    const expires = new Date(state.expiresAt);
    const fmt = new Intl.DateTimeFormat(window.WK.lang, { dateStyle: 'medium', timeStyle: 'short' });
    p.innerHTML = `
      <div style="display:grid;gap:.5rem">
        <h2>${esc(t('gk.done.t'))}</h2>
        <p class="desc">${esc(state.reused ? t('gk.done.reused') : t('gk.done.d'))}</p>
      </div>
      <div class="ticket">
        <div class="ticket-main">
          <div class="ticket-top">
            <span class="ticket-brand">Waraku Hub</span>
            <span class="ticket-kind">${esc(t('ticket.kind'))}</span>
          </div>
          <div class="ticket-key" id="the-key">${esc(state.key)}</div>
          <dl class="ticket-meta">
            <dt>${esc(t('gk.left'))}</dt><dt>${esc(t('gk.expires'))}</dt>
            <dd class="countdown" id="left">${fmtLeft(state.expiresAt - Date.now())}</dd><dd>${esc(fmt.format(expires))}</dd>
          </dl>
        </div>
        <div class="ticket-stub"><span>${esc(t('ticket.stub'))}: ${esc(state.hwid)}</span><span class="kanji-sm" aria-hidden="true">和</span></div>
      </div>
      <div class="panel-actions" style="width:100%"><button class="btn btn-primary" id="copy-key" type="button">${esc(t('gk.copy'))}</button></div>`;

    $('#copy-key').onclick = async (e) => {
      if (await copy(state.key)) {
        toast(t('gk.copied'));
        e.currentTarget.textContent = t('gk.copied');
      }
    };
    timer = setInterval(() => {
      const left = state.expiresAt - Date.now();
      const el = $('#left');
      if (el) el.textContent = fmtLeft(left);
      if (left <= 0) {
        clearInterval(timer);
        errorCode = 'expired_key';
        $('#gk-error').textContent = t('gk.expired');
        $('#gk-error').hidden = false;
      }
    }, 1000);
  }

  function render() {
    renderDevice();
    renderRail();
    showError();
    renderPanel();
  }

  document.addEventListener('DOMContentLoaded', async () => {
    const params = new URLSearchParams(location.search);
    const hwid = new URLSearchParams(location.hash.slice(1)).get('hwid') || params.get('hwid');
    errorCode = params.get('error');
    if (hwid || errorCode) history.replaceState(null, '', '/getkey');

    const [info, r] = await Promise.all([
      api('/api/v1/info'),
      hwid ? api('/api/flow/start', { hwid }) : api('/api/flow/state'),
    ]);
    if (info && info.loadstring) loadstring = info.loadstring;

    if (r.ok) {
      state = r;
    } else if (r.error === 'no_flow') {
      state = { stage: 'nohwid' };
    } else {
      errorCode = r.error || 'generic';
      state = { stage: 'nohwid' };
    }
    render();
    onLang(() => { if (state.stage !== 'captcha') render(); else { renderRail(); renderDevice(); showError(); } });
  });
})();
