(function () {
  'use strict';
  const { t, onLang, toast, copy } = window.WK;
  const $ = (s) => document.querySelector(s);

  let info = null;
  let stats = null;
  let games = [];
  let log = [];

  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function renderGames() {
    $('#games-list').innerHTML = games.map((g) => `
      <li>
        <span class="g-name">${esc(g.name)}</span>
        <span class="g-feat">${esc((g.features || []).join(', '))}</span>
        <span class="status ${g.status === 'updating' ? 'updating' : ''}">${t(g.status === 'updating' ? 'games.updating' : 'games.working')}</span>
      </li>`).join('');
  }

  function renderLog() {
    const fmt = new Intl.DateTimeFormat(window.WK.lang, { day: 'numeric', month: 'long', year: 'numeric' });
    $('#changelog-list').innerHTML = log.map((e) => `
      <li>
        <div><span class="v">${esc(e.version)}</span><time datetime="${esc(e.date)}">${fmt.format(new Date(e.date))}</time></div>
        <ul>${(e.changes || []).map((c) => `<li>${esc(c)}</li>`).join('')}</ul>
      </li>`).join('');
  }

  function renderStats() {
    if (!stats || stats.activeKeys < 1) return;
    const el = $('#live-stats');
    const n = new Intl.NumberFormat(window.WK.lang);
    el.textContent = t('hero.stats', { active: n.format(stats.activeKeys), issued: n.format(stats.issued24h) });
    el.hidden = false;
  }

  async function copyLoader(btn) {
    if (!info) return;
    if (await copy(info.loadstring)) {
      toast(t('hero.copied'));
      if (btn) {
        btn.textContent = t('hero.copied');
        setTimeout(() => { btn.textContent = t('hero.copy'); }, 1500);
      }
    }
  }

  const get = (u) => fetch(u).then((r) => r.json()).catch(() => null);

  document.addEventListener('DOMContentLoaded', async () => {
    $('#copy-loader').addEventListener('click', (e) => copyLoader(e.currentTarget));
    $('#copy-loader-2').addEventListener('click', (e) => copyLoader(e.currentTarget));

    const [i, s, g, c] = await Promise.all([get('/api/v1/info'), get('/api/v1/stats'), get('/api/v1/games'), get('/api/v1/changelog')]);
    if (i) {
      info = i;
      $('#loadstring').textContent = i.loadstring;
      ['#discord-link', '#discord-link-2'].forEach((sel) => { $(sel).href = i.discord; });
    }
    if (s) stats = s;
    if (g) games = g.games;
    if (c) log = c.entries;
    renderGames();
    renderLog();
    renderStats();
    onLang(() => { renderGames(); renderLog(); renderStats(); });
  });
})();
