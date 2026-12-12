(function () {
  'use strict';
  const { t, onLang, toast, copy } = window.WK;
  const $ = (s) => document.querySelector(s);

  let site = null;
  let stats = null;

  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  // Hide a section and the nav links that point at it.
  function toggleSection(id, visible) {
    const sec = document.getElementById(id);
    if (sec) sec.hidden = !visible;
    document.querySelectorAll(`a[href="#${id}"]`).forEach((a) => { a.hidden = !visible; });
  }

  function renderGames() {
    const games = site?.games || [];
    $('#games-list').innerHTML = games.map((g) => `
      <li>
        <span class="g-name">${esc(g.name)}</span>
        <span class="g-feat">${esc((g.features || []).join(', '))}</span>
        <span class="status ${g.status === 'updating' ? 'updating' : ''}">${t(g.status === 'updating' ? 'games.updating' : 'games.working')}</span>
      </li>`).join('');
    $('#games-list').hidden = games.length === 0;
    $('#games-empty').hidden = !site || games.length > 0;
  }

  function renderExecutors() {
    const list = site?.executors || [];
    $('#exec-body').innerHTML = list.map((e) => `
      <tr><td>${esc(e.name)}</td><td>${esc(e.platform)}</td>
      <td><span class="status ${e.status === 'partial' ? 'updating' : ''}">${t(e.status === 'partial' ? 'exec.partial' : 'exec.full')}</span></td></tr>`).join('');
    toggleSection('executors', list.length > 0);
  }

  function renderLog() {
    const log = site?.changelog || [];
    const fmt = new Intl.DateTimeFormat(window.WK.lang, { day: 'numeric', month: 'long', year: 'numeric' });
    const date = (d) => { const x = new Date(d); return Number.isNaN(x.getTime()) ? d : fmt.format(x); };
    $('#changelog-list').innerHTML = log.map((e) => `
      <li>
        <div><span class="v">${esc(e.version)}</span><time datetime="${esc(e.date)}">${esc(date(e.date))}</time></div>
        <ul>${(e.changes || []).map((c) => `<li>${esc(c)}</li>`).join('')}</ul>
      </li>`).join('');
    toggleSection('changelog', log.length > 0);
  }

  function renderStats() {
    const el = $('#live-stats');
    if (!stats || !Number.isFinite(stats.activeKeys) || !Number.isFinite(stats.issued24h) || stats.activeKeys < 1) { el.hidden = true; return; }
    const n = new Intl.NumberFormat(window.WK.lang);
    el.textContent = t('hero.stats', { active: n.format(stats.activeKeys), issued: n.format(stats.issued24h) });
    el.hidden = false;
  }

  function renderSite() {
    if (!site) return;
    if (site.loadstring) $('#loadstring').textContent = site.loadstring;
    document.querySelectorAll('#discord-link, #discord-link-2').forEach((a) => {
      a.hidden = !site.discord;
      if (site.discord) a.href = site.discord;
    });
    $('#announce').hidden = !site.announcement;
    $('#announce-text').textContent = site.announcement || '';
  }

  function renderAll() {
    renderSite();
    renderGames();
    renderExecutors();
    renderLog();
    renderStats();
  }

  async function copyLoader(btn) {
    if (!site) return;
    if (await copy(site.loadstring)) {
      toast(t('hero.copied'));
      if (btn) {
        btn.textContent = t('hero.copied');
        setTimeout(() => { btn.textContent = t('hero.copy'); }, 1500);
      }
    }
  }

  const get = (u) => fetch(u).then((r) => (r.ok ? r.json() : null)).catch(() => null);

  document.addEventListener('DOMContentLoaded', async () => {
    $('#copy-loader').addEventListener('click', (e) => copyLoader(e.currentTarget));
    $('#copy-loader-2').addEventListener('click', (e) => copyLoader(e.currentTarget));

    [site, stats] = await Promise.all([get('/api/v1/site'), get('/api/v1/stats')]);
    renderAll();
    onLang(renderAll);
  });
})();
