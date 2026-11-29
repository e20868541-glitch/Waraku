(function () {
  'use strict';
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const nf = new Intl.NumberFormat('ru');
  const df = new Intl.DateTimeFormat('ru', { dateStyle: 'short', timeStyle: 'short' });

  const PAGE = 25;
  let offset = 0;
  let total = 0;

  let toastTimer;
  function toast(msg) {
    const el = $('.toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 1800);
  }

  async function api(path, method = 'GET', body) {
    const opt = { method, credentials: 'same-origin', headers: {} };
    if (body !== undefined || method !== 'GET') {
      opt.headers['content-type'] = 'application/json';
      opt.body = JSON.stringify(body || {});
    }
    const res = await fetch('/api/admin' + path, opt);
    if (res.status === 401 && path !== '/login') { show(false); throw new Error('unauthorized'); }
    return res.json();
  }

  function show(authed) {
    $('#login-view').hidden = authed;
    $('#dash-view').hidden = !authed;
    $('#logout').hidden = !authed;
  }

  async function loadStats() {
    const s = await api('/stats');
    $('#tiles').innerHTML = [
      [s.activeKeys, 'активных ключей'],
      [s.issued24h, 'выдано за 24 часа'],
      [s.validations24h, 'запусков за 24 часа'],
      [s.premiumKeys, 'премиум-ключей'],
    ].map(([n, l]) => `<div class="tile"><b>${nf.format(n)}</b><span>${l}</span></div>`).join('');

    const max = Math.max(1, ...s.hourly.map((h) => h.n));
    const hf = new Intl.DateTimeFormat('ru', { hour: '2-digit', minute: '2-digit' });
    $('#chart').innerHTML = s.hourly.map((h) => `<i style="height:${(h.n / max) * 100}%" title="${hf.format(new Date(h.t))}: ${h.n}"></i>`).join('');
    $('#chart').setAttribute('aria-label', `Ключей по часам за 24 часа, максимум ${max} в час`);
    if (!$('.chart-axis')) $('#chart').insertAdjacentHTML('afterend', '<div class="chart-axis"><span>24 ч назад</span><span>сейчас</span></div>');

    const f = s.funnel24h;
    const top = Math.max(1, f.started);
    $('#funnel').innerHTML = [
      ['Открыли страницу', f.started],
      ['Прошли капчу', f.captcha],
      ['Пройдено чекпоинтов', f.checkpoint],
      ['Получили ключ', f.issued],
    ].map(([l, n]) => `<li><span>${l}</span><div class="track"><i style="width:${Math.min(100, (n / top) * 100)}%"></i></div><b>${nf.format(n)}</b></li>`).join('');
  }

  function keyStatus(k) {
    if (k.revoked) return 'отозван';
    if (k.expiresAt == null) return k.hwid ? 'навсегда' : (k.durationMs ? `${Math.round(k.durationMs / 86400000)} дн. после запуска` : 'навсегда');
    if (k.expiresAt <= Date.now()) return 'истёк';
    return df.format(new Date(k.expiresAt));
  }

  async function loadKeys() {
    const fd = new FormData($('#filters'));
    const qs = new URLSearchParams({ limit: PAGE, offset, search: fd.get('search') || '', type: fd.get('type') || '', status: fd.get('status') || '' });
    const r = await api('/keys?' + qs);
    total = r.total;
    $('#keys-body').innerHTML = r.rows.length ? r.rows.map((k) => {
      const dead = k.revoked || (k.expiresAt && k.expiresAt <= Date.now());
      return `<tr class="${dead ? 'dead' : ''}">
        <td class="k">${esc(k.key)}</td>
        <td>${esc(k.type)}${k.note ? `<div class="hint">${esc(k.note)}</div>` : ''}</td>
        <td class="h" title="${esc(k.hwid || '')}">${esc(k.hwid || 'не привязан')}</td>
        <td>${esc(keyStatus(k))}</td>
        <td>${nf.format(k.uses)}</td>
        <td><div class="acts">
          <button type="button" data-act="copy" data-key="${esc(k.key)}">Копировать</button>
          ${k.hwid ? `<button type="button" data-act="reset" data-key="${esc(k.key)}">Сбросить HWID</button>` : ''}
          <button type="button" data-act="${k.revoked ? 'restore' : 'revoke'}" data-key="${esc(k.key)}">${k.revoked ? 'Вернуть' : 'Отозвать'}</button>
          <button type="button" class="danger" data-act="delete" data-key="${esc(k.key)}">Удалить</button>
        </div></td></tr>`;
    }).join('') : '<tr><td colspan="6" class="muted">Ключей по этому фильтру нет. Создайте премиум-ключ ниже или дождитесь первых выдач.</td></tr>';
    $('#keys-count').textContent = total ? `${offset + 1}–${Math.min(offset + PAGE, total)} из ${nf.format(total)}` : '';
    $('#prev').disabled = offset === 0;
    $('#next').disabled = offset + PAGE >= total;
  }

  async function loadBlacklist() {
    const r = await api('/blacklist');
    $('#bl-list').innerHTML = r.entries.length ? r.entries.map((e) => `
      <li><div><code>${esc(e.hwid)}</code>${e.reason ? `<div class="hint">${esc(e.reason)}</div>` : ''}</div>
      <button class="btn btn-sm" type="button" data-unban="${esc(e.hwid)}">Разблокировать</button></li>`).join('')
      : '<li class="muted">Список пуст.</li>';
  }

  async function loadConfig() {
    const c = await api('/config');
    const rows = [
      ['Адрес сайта', c.publicUrl],
      ['Префикс ключа', c.keyPrefix],
      ['Срок бесплатного ключа', `${c.keyDurationHours} ч`],
      ['Лимит ключей на IP в сутки', c.maxKeysPerIpPerDay],
      ['Чекпоинтов Linkvertise', c.checkpoints],
      ['Минимум секунд на чекпоинт', c.linkvertiseMinSeconds],
      ['Cloudflare Turnstile', c.turnstile],
      ['Linkvertise', c.linkvertise],
      ['Anti-bypass', c.antiBypass],
    ];
    $('#cfg').innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
  }

  const loadAll = () => Promise.all([loadStats(), loadKeys(), loadBlacklist(), loadConfig()]);

  document.addEventListener('DOMContentLoaded', async () => {
    $('#login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await api('/login', 'POST', { password: e.target.password.value });
      if (r.ok) {
        show(true);
        loadAll();
      } else {
        const el = $('#login-error');
        el.textContent = r.error === 'admin_disabled' ? 'Админка выключена: задайте ADMIN_PASSWORD в .env.' : r.error === 'rate_limited' ? 'Слишком много попыток. Подождите 15 минут.' : 'Неверный пароль.';
        el.hidden = false;
      }
    });

    $('#logout').addEventListener('click', async () => { await api('/logout', 'POST'); show(false); });

    let deb;
    $('#filters').addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(() => { offset = 0; loadKeys(); }, 250); });
    $('#filters').addEventListener('submit', (e) => e.preventDefault());
    $('#prev').addEventListener('click', () => { offset = Math.max(0, offset - PAGE); loadKeys(); });
    $('#next').addEventListener('click', () => { offset += PAGE; loadKeys(); });

    $('#keys-body').addEventListener('click', async (e) => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const key = b.dataset.key;
      const enc = encodeURIComponent(key);
      if (b.dataset.act === 'copy') {
        await navigator.clipboard.writeText(key).catch(() => {});
        return toast('Ключ скопирован');
      }
      if (b.dataset.act === 'reset') { await api(`/keys/${enc}/reset-hwid`, 'POST', {}); toast('HWID сброшен'); }
      if (b.dataset.act === 'revoke') { await api(`/keys/${enc}/revoke`, 'POST', { revoked: true }); toast('Ключ отозван'); }
      if (b.dataset.act === 'restore') { await api(`/keys/${enc}/revoke`, 'POST', { revoked: false }); toast('Ключ возвращён'); }
      if (b.dataset.act === 'delete') {
        if (!confirm(`Удалить ключ ${key}? Это нельзя отменить.`)) return;
        await api(`/keys/${enc}`, 'DELETE', {});
        toast('Ключ удалён');
      }
      loadKeys();
      loadStats();
    });

    const genForm = $('#gen-form');
    genForm.type.addEventListener('change', () => { genForm.days.disabled = genForm.type.value === 'lifetime'; });
    genForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const f = e.target;
      const r = await api('/keys', 'POST', {
        type: f.type.value,
        durationHours: Number(f.days.value) * 24,
        count: Number(f.count.value),
        note: f.note.value || null,
      });
      if (r.ok) {
        const out = $('#gen-out');
        out.value = r.keys.join('\n');
        out.hidden = false;
        out.select();
        toast(`Создано ключей: ${r.keys.length}`);
        loadKeys();
        loadStats();
      }
    });

    $('#bl-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await api('/blacklist', 'POST', { hwid: e.target.hwid.value.trim(), reason: e.target.reason.value });
      if (r.ok) { e.target.reset(); toast('HWID заблокирован'); loadBlacklist(); loadStats(); } else toast('Неверный формат HWID');
    });
    $('#bl-list').addEventListener('click', async (e) => {
      const b = e.target.closest('button[data-unban]');
      if (!b) return;
      await api(`/blacklist/${encodeURIComponent(b.dataset.unban)}`, 'DELETE', {});
      toast('HWID разблокирован');
      loadBlacklist();
    });

    const me = await api('/me');
    show(me.admin);
    if (me.admin) loadAll();
  });
})();
