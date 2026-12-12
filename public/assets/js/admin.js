(function () {
  'use strict';
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const nf = new Intl.NumberFormat('ru');
  const df = new Intl.DateTimeFormat('ru', { dateStyle: 'short', timeStyle: 'short' });
  const TABS = ['overview', 'games', 'assets', 'ui', 'keys', 'changelog', 'loads', 'blacklist', 'settings'];
  const STATUS = { working: 'Работает', updating: 'Обновляется', hidden: 'Скрыта' };
  const ERRORS = {
    name_required: 'Укажите название игры.',
    bad_url: 'Ссылка должна начинаться с https://',
    version_and_changes_required: 'Укажите версию и хотя бы один пункт.',
    too_large: 'Скрипт слишком большой: максимум около 4 МБ.',
    invalid_ui_appearance: 'Проверьте тему, цвет и ID логотипа.',
    invalid_asset: 'Проверьте имя и формат файла. Максимальный размер — 1 МБ.',
    bad_hwid: 'Неверный формат HWID.',
  };

  // ── helpers ──────────────────────────────────────────────────────────
  let toastTimer;
  function toast(msg) {
    const el = $('.toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2000);
  }

  async function api(path, method = 'GET', body) {
    const opt = { method, credentials: 'same-origin', headers: {} };
    if (method !== 'GET') {
      opt.headers['content-type'] = 'application/json';
      opt.body = JSON.stringify(body || {});
    }
    let res;
    try {
      res = await fetch('/api/admin' + path, opt);
    } catch {
      toast('Нет связи с сервером');
      throw new Error('network');
    }
    if (res.status === 401 && path !== '/login') { showApp(false); throw new Error('unauthorized'); }
    const data = await res.json().catch(() => ({ ok: false, error: res.status === 413 ? 'too_large' : 'internal' }));
    if (!res.ok && data.error && path !== '/login') toast(ERRORS[data.error] || 'Ошибка: ' + data.error);
    return data;
  }

  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); toast('Скопировано'); } catch { toast('Не удалось скопировать'); }
  }

  const fmtSize = (n) => (n < 1024 ? `${n} Б` : n < 1048576 ? `${(n / 1024).toFixed(1)} КБ` : `${(n / 1048576).toFixed(2)} МБ`);
  const empty = (cols, text) => `<tr><td colspan="${cols}" class="empty-row">${esc(text)}</td></tr>`;

  // ── routing ──────────────────────────────────────────────────────────
  const loaded = {};
  function route() {
    const tab = TABS.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'overview';
    document.querySelectorAll('[data-tab]').forEach((s) => { s.hidden = s.dataset.tab !== tab; });
    document.querySelectorAll('.side-nav a').forEach((a) => a.setAttribute('aria-current', a.getAttribute('href') === '#' + tab ? 'page' : 'false'));
    $('#mobile-nav').value = '#' + tab;
    LOADERS[tab]();
    loaded[tab] = true;
  }

  function showApp(authed) {
    $('#login-view').hidden = authed;
    $('#app').hidden = !authed;
    if (authed) route();
  }

  // ── overview ─────────────────────────────────────────────────────────
  function renderHourlyChart(hourly) {
    const chart = $('#chart');
    if (!hourly.length) {
      chart.textContent = 'Нет данных за последние 24 часа';
      return;
    }

    const peak = Math.max(...hourly.map(({ n }) => n));
    const magnitude = 10 ** Math.floor(Math.log10(Math.max(1, peak / 4)));
    const step = Math.max(1, [1, 2, 5, 10].find(value => value * magnitude * 4 >= peak) * magnitude);
    const top = step * 4;
    const time = new Intl.DateTimeFormat('ru', { hour: '2-digit', minute: '2-digit' });
    const dateTime = new Intl.DateTimeFormat('ru', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
    const points = hourly.map(({ n }, i) => [
      (i + 0.5) * 100 / hourly.length,
      100 - n * 100 / top,
    ]);
    const slopes = points.slice(1).map(([, y], i) => y - points[i][1]);
    // Match tangents through rising or falling runs and flatten local extrema.
    const tangents = points.map((_, i) => {
      const before = slopes[i - 1];
      const after = slopes[i];
      if (i === 0) return after || 0;
      if (i === points.length - 1) return before || 0;
      return before * after > 0 ? Math.sign(before) * Math.min(Math.abs(before), Math.abs(after)) : 0;
    });
    let line = `M ${points[0].join(' ')}`;
    for (let i = 1; i < points.length; i++) {
      const [x0, y0] = points[i - 1];
      const [x1, y1] = points[i];
      const third = (x1 - x0) / 3;
      line += ` C ${x0 + third} ${y0 + tangents[i - 1] / 3}, ${x1 - third} ${y1 - tangents[i] / 3}, ${x1} ${y1}`;
    }
    const area = `${line} L ${points.at(-1)[0]} 100 L ${points[0][0]} 100 Z`;
    const labels = [0, Math.round((hourly.length - 1) / 2), hourly.length - 1];
    const axis = Array.from({ length: 5 }, (_, i) => nf.format(top - step * i));
    chart.innerHTML = `
      <div class="chart-readout" aria-hidden="true">${peak === 0 ? 'За период ключи не выдавались' : 'Максимум за час — ' + nf.format(peak)}</div>
      <div class="chart-layout">
        <div class="chart-y" aria-hidden="true">${axis.map(label => `<span>${label}</span>`).join('')}</div>
        <div class="chart-plot">
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
            <defs><linearGradient id="chart-fill" x2="0%" y2="100%"><stop stop-color="#bb7487" stop-opacity=".36"/><stop offset="100%" stop-color="#bb7487" stop-opacity="0"/></linearGradient></defs>
            ${axis.map((_, i) => `<line x2="100" y1="${i * 25}" y2="${i * 25}"/>`).join('')}
            <path class="chart-area" d="${area}" fill="url(#chart-fill)"/>
            <path class="chart-line" d="${line}"/>
          </svg>
          <div class="chart-hours" style="--hours:${hourly.length}">
            ${hourly.map(({ t, n }, i) => `<button type="button" class="chart-hour" style="--y:${points[i][1]}%" aria-label="${esc(dateTime.format(new Date(t)) + ' · Выдано ключей: ' + nf.format(n))}"></button>`).join('')}
          </div>
        </div>
        <div class="chart-x" aria-hidden="true">${labels.map(i => `<span>${time.format(new Date(hourly[i].t))}</span>`).join('')}</div>
      </div>`;

    const readout = chart.querySelector('.chart-readout');
    const summary = readout.textContent;
    const show = button => { readout.textContent = button?.getAttribute('aria-label') || summary; };
    for (const button of chart.querySelectorAll('.chart-hour')) {
      button.addEventListener('pointerenter', () => show(button));
      button.addEventListener('focus', () => show(button));
      button.addEventListener('click', () => show(button));
    }
    const focusedHour = () => document.activeElement?.closest('.chart-hour');
    chart.querySelector('.chart-plot').addEventListener('pointerleave', () => show(focusedHour()));
    chart.querySelector('.chart-plot').addEventListener('focusout', event => show(event.relatedTarget?.closest('.chart-hour')));
  }

  async function loadOverview() {
    const [s, info] = await Promise.all([api('/stats'), fetch('/api/v1/info').then((r) => r.json()).catch(() => null)]);
    $('#tiles').innerHTML = [
      [s.activeKeys, 'активных ключей'],
      [s.issued24h, 'выдано за 24 часа'],
      [s.loads24h, 'загрузок скрипта за 24 часа'],
      [s.games, s.games === 1 ? 'игра' : 'игр в хабе'],
    ].map(([n, l]) => `<div class="tile"><b>${nf.format(n || 0)}</b><span>${l}</span></div>`).join('');

    renderHourlyChart(s.hourly);

    const counts = s.funnel24h;
    const stages = [
      ['Начали получение', counts.started],
      ['Прошли капчу', counts.captcha],
      ['Пройдено чекпоинтов', counts.checkpoint],
      ['Получили ключ', counts.issued],
    ];
    const top = Math.max(1, ...stages.map(([, count]) => count));
    $('#funnel').innerHTML = stages.map(([label, count]) => `
      <li>
        <div class="funnel-value"><span>${label}</span><b>${nf.format(count)}</b></div>
        <div class="track" aria-hidden="true"><i style="width:${count / top * 100}%"></i></div>
      </li>`).join('');
    if (info?.loadstring) $('#loader-line').textContent = info.loadstring;
  }

  // ── games ────────────────────────────────────────────────────────────
  let editingId = null;
  let scriptDirty = false;

  async function loadGames() {
    const { games = [] } = await api('/games');
    $('#games-body').innerHTML = games.length ? games.map((g) => `
      <tr>
        <td><b>${esc(g.name)}</b>${g.features.length ? `<div class="hint">${esc(g.features.join(', '))}</div>` : ''}</td>
        <td class="h" title="${esc(g.placeIds)}">${g.placeIds === '*' ? 'любая игра' : esc(g.placeIds || 'не указан')}</td>
        <td><span class="pill ${g.status === 'updating' ? 'updating' : g.status === 'hidden' ? 'hidden-s' : ''}">${STATUS[g.status]}</span></td>
        <td>${g.scriptSize ? `${fmtSize(g.scriptSize)}, v${g.version}` : '<span class="pill bad">нет кода</span>'}</td>
        <td>${df.format(new Date(g.updatedAt))}</td>
        <td><div class="acts"><button type="button" data-edit="${g.id}">Изменить</button></div></td>
      </tr>`).join('') : empty(6, 'Игр пока нет. Нажмите «Добавить игру», укажите Place ID и вставьте скрипт.');
  }

  function openEditor(game) {
    editingId = game?.id ?? null;
    scriptDirty = false;
    $('#game-form-title').textContent = game ? `Игра: ${game.name}` : 'Новая игра';
    $('#g-name').value = game?.name || '';
    $('#g-places').value = game?.placeIds || '';
    $('#g-status').value = game?.status || 'working';
    $('#g-sort').value = game?.sort ?? 0;
    $('#g-features').value = (game?.features || []).join('\n');
    $('#g-script').value = game?.script || '';
    $('#game-delete').hidden = !game;
    $('#game-error').hidden = true;
    updateSize();
    $('#game-form').hidden = false;
    $('#game-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
    $('#g-name').focus({ preventScroll: true });
  }

  function closeEditor() {
    $('#game-form').hidden = true;
    editingId = null;
  }

  function updateSize() {
    const n = new Blob([$('#g-script').value]).size;
    $('#g-size').textContent = n ? fmtSize(n) : 'пусто';
  }

  async function saveGame(e) {
    e.preventDefault();
    const body = {
      name: $('#g-name').value,
      placeIds: $('#g-places').value,
      status: $('#g-status').value,
      sort: $('#g-sort').value,
      features: $('#g-features').value,
    };
    if (editingId == null || scriptDirty) body.script = $('#g-script').value;
    const r = editingId == null ? await api('/games', 'POST', body) : await api(`/games/${editingId}`, 'PUT', body);
    if (!r.ok) {
      $('#game-error').textContent = ERRORS[r.error] || 'Не удалось сохранить.';
      $('#game-error').hidden = false;
      return;
    }
    if (!body.placeIds.trim()) toast('Сохранено. Без Place ID скрипт не будет выдаваться.');
    else toast('Игра сохранена');
    closeEditor();
    loadGames();
  }

  // ── keys ─────────────────────────────────────────────────────────────
  const PAGE = 25;
  let offset = 0;

  function keyStatus(k) {
    if (k.revoked) return 'отозван';
    if (k.expiresAt == null) return k.hwid || !k.durationMs ? 'навсегда' : `${Math.round(k.durationMs / 86400000)} дн. после запуска`;
    if (k.expiresAt <= Date.now()) return 'истёк';
    return df.format(new Date(k.expiresAt));
  }

  async function loadKeys() {
    const r = await api('/keys/search', 'POST', { limit: PAGE, offset, search: $('#f-search').value, type: $('#f-type').value, status: $('#f-status').value });
    const total = r.total || 0;
    $('#keys-body').innerHTML = r.rows?.length ? r.rows.map((k) => {
      const dead = k.revoked || (k.expiresAt && k.expiresAt <= Date.now());
      const key = esc(k.key);
      return `<tr class="${dead ? 'dead' : ''}" data-key-id="${Number(k.id)}">
        <td class="mono">${key}</td>
        <td>${esc(k.type)}${k.note ? `<div class="hint">${esc(k.note)}</div>` : ''}</td>
        <td class="h" title="${esc(k.hwid || '')}">${esc(k.hwid || 'не привязан')}</td>
        <td>${esc(keyStatus(k))}</td>
        <td>${nf.format(k.uses)}</td>
        <td><div class="acts">
          <button type="button" data-act="copy" data-key="${key}">Копировать</button>
          ${k.hwid ? `<button type="button" data-act="reset" data-key="${key}">Сбросить HWID</button>` : ''}
          <button type="button" data-act="${k.revoked ? 'restore' : 'revoke'}" data-key="${key}">${k.revoked ? 'Вернуть' : 'Отозвать'}</button>
          <button type="button" class="danger" data-act="delete" data-key="${key}">Удалить</button>
        </div></td></tr>`;
    }).join('') : empty(6, 'Ключей по этому фильтру нет.');
    $('#keys-count').textContent = total ? `${offset + 1}–${Math.min(offset + PAGE, total)} из ${nf.format(total)}` : '';
    $('#prev').disabled = offset === 0;
    $('#next').disabled = offset + PAGE >= total;
  }

  // ── changelog ────────────────────────────────────────────────────────
  async function loadChangelog() {
    if (!$('#log-date').value) $('#log-date').value = new Date().toISOString().slice(0, 10);
    const { entries = [] } = await api('/changelog');
    $('#log-list').innerHTML = entries.length ? entries.map((e) => `
      <li><div><b>${esc(e.version)}</b> <span class="hint">${esc(e.date)}</span>
        <ul>${e.changes.map((c) => `<li>${esc(c)}</li>`).join('')}</ul></div>
        <button class="btn btn-sm danger" type="button" data-del-log="${e.id}">Удалить</button></li>`).join('')
      : '<li class="empty-li">Записей пока нет.</li>';
  }

  // ── loads ────────────────────────────────────────────────────────────
  async function loadLoads() {
    const q = $('#loads-search').value.trim().toLowerCase();
    if (q && !/^[0-9a-f]{1,12}$/.test(q)) {
      $('#loads-body').innerHTML = empty(5, 'Введите тег лицензии (до 12 шестнадцатеричных символов).');
      return;
    }
    const { loads = [] } = await api('/loads?search=' + encodeURIComponent(q));
    $('#loads-body').innerHTML = loads.length ? loads.map((l) => `
      <tr>
        <td>${df.format(new Date(l.createdAt))}</td>
        <td>${l.ok ? '<span class="pill">выдан</span>' : `<span class="pill bad">${esc(l.reason || 'отказ')}</span>`}</td>
        <td>${esc(l.gameName || (l.placeId ? 'place ' + l.placeId : '—'))}</td>
        <td class="mono">${l.keyId == null ? '—' : '#' + Number(l.keyId)}</td>
        <td class="mono">${esc(l.fp || '—')}</td>
      </tr>`).join('') : empty(5, q ? 'По этому запросу ничего не найдено.' : 'Загрузок пока не было.');
  }

  // ── blacklist ────────────────────────────────────────────────────────
  async function loadBlacklist() {
    const { entries = [] } = await api('/blacklist');
    $('#bl-list').innerHTML = entries.length ? entries.map((e) => `
      <li><div><code>${esc(e.hwid)}</code>${e.reason ? `<div class="hint">${esc(e.reason)}</div>` : ''}</div>
      <button class="btn btn-sm" type="button" data-unban="${esc(e.hwid)}">Разблокировать</button></li>`).join('')
      : '<li class="empty-li">Список пуст.</li>';
  }

  // ── settings ─────────────────────────────────────────────────────────
  async function loadSettings() {
    const [{ settings: s }, c] = await Promise.all([api('/settings'), api('/config')]);
    $('#s-discord').value = s.discord_url;
    $('#s-announce').value = s.announcement;
    $('#s-exec').value = s.executors;
    $('#s-enabled').checked = s.keys_enabled !== '0';
    $('#s-hours').value = s.key_hours;
    $('#s-cps').value = s.checkpoints;
    $('#s-maxip').value = s.max_keys_per_ip;
    const on = (v) => (v === 'test' ? 'тестовый режим' : v === 'off' ? 'выключено' : 'подключено');
    $('#cfg').innerHTML = [
      ['Адрес сайта', c.publicUrl],
      ['База данных', c.database === 'supabase' ? 'Supabase' : 'локальная SQLite'],
      ['Cloudflare Turnstile', on(c.turnstile)],
      ['Linkvertise', on(c.linkvertise)],
      ['Защита от обхода Linkvertise', on(c.antiBypass)],
      ['Минимум секунд на чекпоинт', c.linkvertiseMinSeconds],
    ].map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
  }

  let currentAssets = [];
  async function loadAssets() {
    const [files, games] = await Promise.all([api('/assets'), api('/games')]);
    if (!files.ok || !games.ok) return;
    const select = $('#asset-game');
    const chosen = select.value;
    select.replaceChildren(...games.games.map((game) => new Option(game.name, String(game.id))));
    if (games.games.some((game) => String(game.id) === chosen)) select.value = chosen;
    currentAssets = files.assets;
    $('#assets-body').innerHTML = currentAssets.length ? currentAssets.map((asset, index) => {
      const file = esc(asset.slug);
      const url = '/api/admin/assets/' + Number(asset.game_id) + '/' + encodeURIComponent(asset.slug);
      return `<tr>
        <td><code>${file}</code></td><td>${esc(asset.game_name)}</td><td>${fmtSize(Number(asset.size))}</td>
        <td>${asset.enabled ? 'По ключу' : 'Выключен'}</td>
        <td class="actions">
          <button type="button" class="btn btn-sm" data-asset-copy="${index}">Имя</button>
          <a class="btn btn-sm" href="${url}" download>Скачать</a>
          <button type="button" class="btn btn-sm" data-asset-toggle="${index}">${asset.enabled ? 'Выключить' : 'Включить'}</button>
        </td>
      </tr>`;
    }).join('') : empty(5, 'Ассетов пока нет.');
  }

  function fileBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result.split(',', 2)[1]);
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
  }

  const uiFields = ['theme', 'accent', 'logo'];
  let uiLoaded = false;

  function fillAppearance(appearance) {
    for (const name of uiFields) $('#ui-form').elements[name].value = appearance[name] ?? '';
  }

  function readAppearanceForm() {
    return Object.fromEntries(uiFields.map((name) => [name, $('#ui-form').elements[name].value.trim()]));
  }

  async function loadAppearance() {
    if (uiLoaded) return;
    const result = await api('/ui-appearance');
    if (!result.ok) return;
    fillAppearance(result.appearance);
    uiLoaded = true;
    $('#ui-form button[type=submit]').disabled = false;
  }

  const LOADERS = { overview: loadOverview, games: loadGames, assets: loadAssets, ui: loadAppearance, keys: loadKeys, changelog: loadChangelog, loads: loadLoads, blacklist: loadBlacklist, settings: loadSettings };

  // ── wiring ───────────────────────────────────────────────────────────
  document.addEventListener('DOMContentLoaded', async () => {
    const mobileNav = $('#mobile-nav');
    for (const link of document.querySelectorAll('.side-nav a')) {
      mobileNav.add(new Option(link.textContent, link.hash));
    }
    mobileNav.addEventListener('change', () => { location.hash = mobileNav.value; });
    window.addEventListener('hashchange', () => { if (!$('#app').hidden) route(); });

    $('#login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await api('/login', 'POST', { password: $('#login-password').value });
      if (r.ok) { $('#login-password').value = ''; showApp(true); return; }
      const el = $('#login-error');
      el.textContent = r.error === 'admin_disabled' ? 'Админка выключена: задайте ADMIN_PASSWORD.' : r.error === 'rate_limited' ? 'Слишком много попыток. Подождите 15 минут.' : 'Неверный пароль.';
      el.hidden = false;
    });
    $('#logout').addEventListener('click', async () => { await api('/logout', 'POST'); showApp(false); });
    document.addEventListener('click', (e) => {
      const b = e.target.closest('[data-copy]');
      if (b) copyText($(b.dataset.copy).textContent);
    });

    // games
    $('#game-new').addEventListener('click', () => openEditor(null));
    $('#game-cancel').addEventListener('click', closeEditor);
    $('#game-form').addEventListener('submit', saveGame);
    $('#g-script').addEventListener('input', () => { scriptDirty = true; updateSize(); });
    $('#g-script').addEventListener('keydown', (e) => {
      if (e.key !== 'Tab' || e.shiftKey) return;
      e.preventDefault();
      const t = e.target;
      t.setRangeText('    ', t.selectionStart, t.selectionEnd, 'end');
      scriptDirty = true;
    });
    $('#g-file').addEventListener('change', async (e) => {
      const f = e.target.files[0];
      if (!f) return;
      if (f.size > 4 * 1024 * 1024) { toast(ERRORS.too_large); return; }
      $('#g-script').value = await f.text();
      scriptDirty = true;
      updateSize();
      e.target.value = '';
      toast(`Загружен ${f.name}`);
    });
    $('#games-body').addEventListener('click', async (e) => {
      const b = e.target.closest('[data-edit]');
      if (!b) return;
      const r = await api(`/games/${b.dataset.edit}`);
      if (r.ok) openEditor(r.game);
    });
    $('#game-delete').addEventListener('click', async () => {
      if (editingId == null || !confirm('Удалить игру вместе со скриптом? Это нельзя отменить.')) return;
      const r = await api(`/games/${editingId}`, 'DELETE');
      if (r.ok) { toast('Игра удалена'); closeEditor(); loadGames(); }
    });

    const uiForm = $('#ui-form');
    uiForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const submit = uiForm.querySelector('button[type=submit]');
      if (!uiLoaded || submit.disabled) return;
      submit.disabled = true;
      try {
        const result = await api('/ui-appearance', 'PUT', readAppearanceForm());
        if (result.ok) { fillAppearance(result.appearance); $('#ui-status').textContent = 'Опубликовано. Оформление применится при следующем запуске.'; }
      } catch {
        $('#ui-status').textContent = 'Не удалось сохранить оформление.';
      } finally {
        submit.disabled = false;
      }
    });
    $('#ui-reset').addEventListener('click', () => fillAppearance({}));
    $('#ui-export').addEventListener('click', () => {
      const file = new Blob([JSON.stringify(readAppearanceForm(), null, 2)], { type: 'application/json' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(file);
      link.download = 'waraku-ui.json';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    });
    $('#ui-import').addEventListener('change', async (event) => {
      const { files } = event.target;
      const file = files[0];
      if (!file) return;
      try {
        if (file.size > 4096) throw new Error('size');
        const data = JSON.parse(await file.text());
        if (!data || Array.isArray(data) || typeof data !== 'object'
            || Object.keys(data).some((name) => !uiFields.includes(name) || typeof data[name] !== 'string')
            || !['', 'Dark', 'Light'].includes(data.theme ?? '')
            || (data.accent && !/^#[0-9a-f]{6}$/i.test(data.accent))
            || (data.logo && !/^[1-9][0-9]{0,19}$/.test(data.logo))) throw new Error('format');
        fillAppearance(data);
        $('#ui-status').textContent = 'Файл загружен в редактор. Нажмите «Опубликовать», чтобы применить.';
      } catch {
        toast('Укажите JSON с корректными полями theme, accent и logo.');
      } finally {
        event.target.value = '';
      }
    });
    $('#asset-file').addEventListener('change', () => {
      const file = $('#asset-file').files[0];
      if (file) $('#asset-slug').value = file.name.toLowerCase().replace(/[^a-z0-9_.-]/g, '-');
    });
    $('#asset-upload').addEventListener('submit', async (e) => {
      e.preventDefault();
      const file = $('#asset-file').files[0];
      const slug = $('#asset-slug').value.trim().toLowerCase();
      const game = Number($('#asset-game').value);
      if (!file || file.size > 1048576 || !/^[a-z0-9][a-z0-9_-]{0,62}\.(png|jpe?g|webp)$/.test(slug)) {
        return toast(ERRORS.invalid_asset);
      }
      if (currentAssets.some((asset) => Number(asset.game_id) === game && asset.slug === slug)
          && !confirm('Заменить файл ' + slug + '?')) return;
      const button = e.submitter;
      if (button) button.disabled = true;
      try {
        const data = await fileBase64(file);
        const result = await api('/assets/' + game + '/' + encodeURIComponent(slug), 'PUT', { data });
        if (result.ok) {
          $('#asset-file').value = '';
          $('#asset-slug').value = '';
          toast('Файл сохранён');
          await loadAssets();
        }
      } catch {
        toast('Не удалось загрузить файл');
      } finally {
        if (button) button.disabled = false;
      }
    });
    $('#assets-body').addEventListener('click', async (e) => {
      const button = e.target.closest('button');
      if (!button) return;
      const asset = currentAssets[Number(button.dataset.assetCopy ?? button.dataset.assetToggle)];
      if (!asset) return;
      if (button.dataset.assetCopy !== undefined) return copyText(asset.slug);
      button.disabled = true;
      try {
        const result = await api('/assets/' + Number(asset.game_id) + '/' + encodeURIComponent(asset.slug), 'PATCH', {
          enabled: !asset.enabled,
        });
        if (result.ok) await loadAssets();
      } finally {
        button.disabled = false;
      }
    });

    // keys
    let deb;
    $('#filters').addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(() => { offset = 0; loadKeys(); }, 250); });
    $('#filters').addEventListener('submit', (e) => e.preventDefault());
    $('#prev').addEventListener('click', () => { offset = Math.max(0, offset - PAGE); loadKeys(); });
    $('#next').addEventListener('click', () => { offset += PAGE; loadKeys(); });
    $('#keys-body').addEventListener('click', async (e) => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const key = b.dataset.key;
      const enc = b.closest('tr').dataset.keyId;
      if (b.dataset.act === 'copy') return copyText(key);
      if (b.dataset.act === 'reset') { await api(`/keys/${enc}/reset-hwid`, 'POST'); toast('HWID сброшен'); }
      if (b.dataset.act === 'revoke') { await api(`/keys/${enc}/revoke`, 'POST', { revoked: true }); toast('Ключ отозван'); }
      if (b.dataset.act === 'restore') { await api(`/keys/${enc}/revoke`, 'POST', { revoked: false }); toast('Ключ возвращён'); }
      if (b.dataset.act === 'delete') {
        if (!confirm(`Удалить ключ ${key}? Это нельзя отменить.`)) return;
        await api(`/keys/${enc}`, 'DELETE');
        toast('Ключ удалён');
      }
      loadKeys();
    });
    $('#gen-type').addEventListener('change', () => { $('#gen-days').disabled = $('#gen-type').value === 'lifetime'; });
    $('#gen-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await api('/keys', 'POST', {
        type: $('#gen-type').value,
        durationHours: Number($('#gen-days').value) * 24,
        count: Number($('#gen-count').value),
        note: $('#gen-note').value || null,
      });
      if (!r.ok) return;
      const out = $('#gen-out');
      out.value = r.keys.join('\n');
      out.hidden = false;
      out.select();
      toast(`Создано ключей: ${r.keys.length}`);
      loadKeys();
    });

    // changelog
    $('#log-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await api('/changelog', 'POST', { version: $('#log-version').value, date: $('#log-date').value, changes: $('#log-changes').value });
      if (!r.ok) return;
      $('#log-version').value = '';
      $('#log-changes').value = '';
      toast('Опубликовано');
      loadChangelog();
    });
    $('#log-list').addEventListener('click', async (e) => {
      const b = e.target.closest('[data-del-log]');
      if (!b || !confirm('Удалить эту запись?')) return;
      await api(`/changelog/${b.dataset.delLog}`, 'DELETE');
      loadChangelog();
    });

    // loads
    let debL;
    $('#loads-search').addEventListener('input', () => { clearTimeout(debL); debL = setTimeout(loadLoads, 300); });

    // blacklist
    $('#bl-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await api('/blacklist', 'POST', { hwid: $('#bl-hwid').value.trim(), reason: $('#bl-reason').value });
      if (r.ok) { e.target.reset(); toast('Устройство заблокировано'); loadBlacklist(); }
    });
    $('#bl-list').addEventListener('click', async (e) => {
      const b = e.target.closest('[data-unban]');
      if (!b) return;
      await api(`/blacklist/${encodeURIComponent(b.dataset.unban)}`, 'DELETE');
      toast('Устройство разблокировано');
      loadBlacklist();
    });

    // settings
    $('#settings-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await api('/settings', 'PUT', {
        discord_url: $('#s-discord').value.trim(),
        announcement: $('#s-announce').value.trim(),
        executors: $('#s-exec').value,
        keys_enabled: $('#s-enabled').checked ? '1' : '0',
        key_hours: $('#s-hours').value,
        checkpoints: $('#s-cps').value,
        max_keys_per_ip: $('#s-maxip').value,
      });
      if (r.ok) toast('Настройки сохранены');
    });

    const me = await api('/me');
    showApp(!!me.admin);
  });
})();
