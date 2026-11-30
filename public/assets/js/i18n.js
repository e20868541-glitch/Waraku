/* Waraku Hub — RU/EN strings and shared page helpers. */
(function () {
  'use strict';

  const DICT = {
    ru: {
      'nav.how': 'Как получить ключ',
      'nav.games': 'Игры',
      'nav.features': 'Возможности',
      'nav.changelog': 'Обновления',
      'nav.faq': 'Вопросы',
      'nav.getkey': 'Получить ключ',
      'nav.menu': 'Меню',
      'err.keys_paused': 'Выдача ключей временно приостановлена. Загляните чуть позже или в наш Discord.',
      'games.empty': 'Список игр скоро появится. Следите за новостями в Discord.',

      'hero.title': 'Скрипты для Roblox без лишнего шума',
      'hero.lead': 'Waraku Hub — один лоадер для скриптов Roblox. Получите бесплатный ключ, вставьте его в окно хаба, и скрипт для вашей игры загрузится сам.',
      'hero.copy': 'Копировать',
      'hero.copied': 'Скопировано',
      'hero.getkey': 'Получить ключ',
      'hero.discord': 'Discord',
      'hero.stats': '{active} активных ключей, {issued} выдано за сутки',

      'ticket.kind': 'Бесплатный ключ',
      'ticket.valid': 'Действует',
      'ticket.valid.v': '24 часа',
      'ticket.device': 'Устройство',
      'ticket.device.v': 'одно',
      'ticket.stub': 'Привязан к HWID',

      'how.title': 'Ключ за пару минут',
      'how.lead': 'Ключ бесплатный и живёт 24 часа. Он привязывается к одному устройству, поэтому делиться им бесполезно.',
      'how.s1.t': 'Скопируйте ссылку',
      'how.s1.d': 'Запустите лоадер и нажмите «Copy key link». В буфере окажется ссылка на этот сайт с вашим HWID.',
      'how.s2.t': 'Пройдите капчу',
      'how.s2.d': 'Откройте ссылку в браузере. Cloudflare за пару секунд проверит, что вы не бот.',
      'how.s3.t': 'Пройдите Linkvertise',
      'how.s3.d': 'Короткое задание на Linkvertise. Так мы оплачиваем серверы и держим хаб бесплатным.',
      'how.s4.t': 'Вставьте ключ',
      'how.s4.d': 'Скопируйте ключ и вставьте его в окно хаба. Лоадер запомнит его до конца срока.',

      'games.title': 'Поддерживаемые игры',
      'games.lead': 'Хаб сам определяет игру и загружает нужный скрипт. Если игры нет в списке, скрипт для неё пока не готов.',
      'games.working': 'Работает',
      'games.updating': 'Обновляется',

      'feat.title': 'Как это устроено',
      'feat.1.t': 'Одна строка для всех игр',
      'feat.1.d': 'Лоадер узнаёт игру по Place ID и загружает нужный скрипт. Отдельные ссылки под каждую игру не нужны.',
      'feat.2.t': 'Ключ на одно устройство',
      'feat.2.d': 'Ключ привязан к HWID. Слитый в общий чат ключ у других просто не сработает.',
      'feat.3.t': 'Скрипты не лежат в открытом доступе',
      'feat.3.d': 'Скрипт выдаётся только лоадеру с действующим ключом. Прямой ссылки на файл нет.',
      'feat.4.t': 'Премиум без рекламы',
      'feat.4.d': 'Премиум-ключи выдаются в нашем Discord и пропускают капчу и Linkvertise.',
      'feat.5.t': 'Премиум без рекламы',
      'feat.5.d': 'Премиум-ключи из Discord работают от 30 дней до навсегда и не требуют Linkvertise.',
      'feat.6.t': 'Лёгкий интерфейс',
      'feat.6.d': 'Тёмное окно без лишней анимации, которое не просаживает FPS на слабых устройствах.',

      'exec.title': 'Экзекуторы',
      'exec.lead': 'Лоадеру нужны стандартные функции: request, setclipboard и writefile.',
      'exec.name': 'Экзекутор',
      'exec.platform': 'Платформа',
      'exec.status': 'Статус',
      'exec.full': 'Полная поддержка',
      'exec.partial': 'Без сохранения ключа',

      'log.title': 'Обновления',

      'faq.title': 'Вопросы',
      'faq.1.q': 'Почему ключ не подходит на другом устройстве?',
      'faq.1.a': 'Ключ привязывается к HWID того устройства, с которого скопирована ссылка. На другом устройстве получите отдельный ключ, это тоже бесплатно.',
      'faq.2.q': 'Ключ истёк раньше 24 часов',
      'faq.2.a': 'Срок считается с момента выдачи, а не с момента первого запуска. Посмотрите время окончания на странице ключа.',
      'faq.3.q': 'Linkvertise вернул меня с ошибкой',
      'faq.3.a': 'Обычно это значит, что задание пропущено или открыто в другом браузере. Пройдите весь путь в одном браузере, не закрывая вкладку.',
      'faq.4.q': 'Можно ли без рекламы?',
      'faq.4.a': 'Да, премиум-ключ. Его выдают в нашем Discord, он действует дольше и пропускает все шаги.',
      'faq.5.q': 'Я сменил ПК, ключ премиум',
      'faq.5.a': 'Напишите в Discord в канал поддержки. Мы сбросим привязку, и ключ встанет на новое устройство при первом запуске.',

      'cta.title': 'Ключ ждёт вас',
      'cta.lead': 'Запустите лоадер, нажмите «Copy key link» и откройте ссылку.',

      'foot.rights': 'Waraku Hub не связан с Roblox Corporation.',
      'foot.terms': 'Условия',
      'foot.status': 'API',

      // getkey page
      'gk.title': 'Получение ключа',
      'gk.step.captcha': 'Капча',
      'gk.step.cp': 'Чекпоинт {n}',
      'gk.step.key': 'Ключ',
      'gk.device': 'Устройство',
      'gk.captcha.t': 'Подтвердите, что вы человек',
      'gk.captcha.d': 'Проверка Cloudflare занимает пару секунд. После неё откроется задание Linkvertise.',
      'gk.captcha.verifying': 'Проверяем…',
      'gk.cp.t': 'Чекпоинт {n} из {total}',
      'gk.cp.d': 'Откроется Linkvertise. Выполните задание, и вас вернёт сюда автоматически. Не закрывайте браузер.',
      'gk.cp.go': 'Перейти к чекпоинту {n}',
      'gk.cp.leaving': 'Открываем Linkvertise…',
      'gk.done.t': 'Ключ готов',
      'gk.done.d': 'Скопируйте ключ и вставьте его в окно Waraku Hub.',
      'gk.done.reused': 'У этого устройства уже есть действующий ключ. Новый понадобится, когда этот истечёт.',
      'gk.copy': 'Копировать ключ',
      'gk.copied': 'Ключ скопирован',
      'gk.left': 'Осталось',
      'gk.expires': 'Истекает',
      'gk.expired': 'Ключ истёк. Обновите страницу, чтобы получить новый.',
      'gk.nohwid.t': 'Откройте эту страницу из хаба',
      'gk.nohwid.d': 'Ключ привязывается к устройству, поэтому нужна ссылка с вашим HWID. Запустите лоадер и нажмите «Copy key link», затем вставьте ссылку в браузер.',
      'gk.loader': 'Лоадер',
      'gk.home': 'На главную',
      'gk.retry': 'Начать заново',

      'err.session_expired': 'Сессия устарела. Начните заново: снова скопируйте ссылку в хабе.',
      'err.bypass': 'Чекпоинт не засчитан. Пройдите задание Linkvertise полностью, в этом же браузере.',
      'err.too_fast': 'Вы вернулись слишком быстро. Пройдите задание Linkvertise до конца.',
      'err.quota': 'С вашей сети сегодня уже получено много ключей. Попробуйте завтра или получите премиум.',
      'err.captcha_failed': 'Капча не прошла проверку. Попробуйте ещё раз.',
      'err.blacklisted': 'Это устройство заблокировано. Если это ошибка, напишите в Discord.',
      'err.bad_hwid': 'Ссылка повреждена. Скопируйте её из хаба ещё раз.',
      'err.rate_limited': 'Слишком много запросов. Подождите минуту.',
      'err.network': 'Нет связи с сервером. Проверьте интернет и обновите страницу.',
      'err.generic': 'Что-то пошло не так. Обновите страницу.',
    },

    en: {
      'nav.how': 'How to get a key',
      'nav.games': 'Games',
      'nav.features': 'Features',
      'nav.changelog': 'Changelog',
      'nav.faq': 'FAQ',
      'nav.getkey': 'Get key',
      'nav.menu': 'Menu',
      'err.keys_paused': 'Key issuing is paused for now. Check back later or visit our Discord.',
      'games.empty': 'The game list is coming soon. Follow the news in our Discord.',

      'hero.title': 'Roblox scripts without the noise',
      'hero.lead': 'Waraku Hub is one loader for Roblox scripts. Get a free key, paste it into the hub window, and the script for your game loads by itself.',
      'hero.copy': 'Copy',
      'hero.copied': 'Copied',
      'hero.getkey': 'Get key',
      'hero.discord': 'Discord',
      'hero.stats': '{active} active keys, {issued} issued in the last 24 hours',

      'ticket.kind': 'Free key',
      'ticket.valid': 'Valid for',
      'ticket.valid.v': '24 hours',
      'ticket.device': 'Devices',
      'ticket.device.v': 'one',
      'ticket.stub': 'Bound to HWID',

      'how.title': 'A key in a couple of minutes',
      'how.lead': 'Keys are free and last 24 hours. Each key is bound to one device, so sharing it does nothing.',
      'how.s1.t': 'Copy the link',
      'how.s1.d': 'Run the loader and press "Copy key link". Your clipboard gets a link to this site with your HWID.',
      'how.s2.t': 'Pass the captcha',
      'how.s2.d': 'Open the link in a browser. Cloudflare checks that you are not a bot in a few seconds.',
      'how.s3.t': 'Complete Linkvertise',
      'how.s3.d': 'A short Linkvertise task. It pays for the servers and keeps the hub free.',
      'how.s4.t': 'Paste the key',
      'how.s4.d': 'Copy the key and paste it into the hub window. The loader remembers it until it expires.',

      'games.title': 'Supported games',
      'games.lead': 'The hub detects the game and loads the right script. If a game is not listed, its script is not ready yet.',
      'games.working': 'Working',
      'games.updating': 'Updating',

      'feat.title': 'How it works',
      'feat.1.t': 'One line for every game',
      'feat.1.d': 'The loader detects the game by its Place ID and loads the right script. No separate link per game.',
      'feat.2.t': 'One key, one device',
      'feat.2.d': 'Keys are bound to a HWID. A key leaked into a public chat simply will not work for others.',
      'feat.3.t': 'Scripts are never public',
      'feat.3.d': 'A script is only sent to the loader with a valid key. There is no direct link to the file.',
      'feat.4.t': 'Premium, no ads',
      'feat.4.d': 'Premium keys are issued in our Discord and skip the captcha and Linkvertise.',
      'feat.5.t': 'Premium, no ads',
      'feat.5.d': 'Premium keys from our Discord last from 30 days to forever and skip Linkvertise.',
      'feat.6.t': 'Light interface',
      'feat.6.d': 'A dark window without heavy animation that will not drop FPS on weak devices.',

      'exec.title': 'Executors',
      'exec.lead': 'The loader needs standard functions: request, setclipboard and writefile.',
      'exec.name': 'Executor',
      'exec.platform': 'Platform',
      'exec.status': 'Status',
      'exec.full': 'Full support',
      'exec.partial': 'Key is not saved',

      'log.title': 'Changelog',

      'faq.title': 'FAQ',
      'faq.1.q': 'Why does my key not work on another device?',
      'faq.1.a': 'A key is bound to the HWID of the device the link was copied from. Get a separate key on the other device, it is free too.',
      'faq.2.q': 'My key expired before 24 hours',
      'faq.2.a': 'The timer starts when the key is issued, not when you first run it. The key page shows the exact expiry time.',
      'faq.3.q': 'Linkvertise sent me back with an error',
      'faq.3.a': 'Usually the task was skipped or opened in another browser. Go through the whole path in one browser without closing the tab.',
      'faq.4.q': 'Can I skip the ads?',
      'faq.4.a': 'Yes, with a premium key. They are issued in our Discord, last longer and skip every step.',
      'faq.5.q': 'I changed PCs and have a premium key',
      'faq.5.a': 'Write to the support channel in Discord. We reset the binding and the key attaches to your new device on first run.',

      'cta.title': 'Your key is waiting',
      'cta.lead': 'Run the loader, press "Copy key link" and open the link.',

      'foot.rights': 'Waraku Hub is not affiliated with Roblox Corporation.',
      'foot.terms': 'Terms',
      'foot.status': 'API',

      'gk.title': 'Get your key',
      'gk.step.captcha': 'Captcha',
      'gk.step.cp': 'Checkpoint {n}',
      'gk.step.key': 'Key',
      'gk.device': 'Device',
      'gk.captcha.t': 'Confirm you are human',
      'gk.captcha.d': 'The Cloudflare check takes a few seconds. After it, the Linkvertise task opens.',
      'gk.captcha.verifying': 'Verifying…',
      'gk.cp.t': 'Checkpoint {n} of {total}',
      'gk.cp.d': 'Linkvertise will open. Finish the task and you will be sent back here automatically. Keep this browser open.',
      'gk.cp.go': 'Go to checkpoint {n}',
      'gk.cp.leaving': 'Opening Linkvertise…',
      'gk.done.t': 'Your key is ready',
      'gk.done.d': 'Copy the key and paste it into the Waraku Hub window.',
      'gk.done.reused': 'This device already has an active key. You will need a new one when it expires.',
      'gk.copy': 'Copy key',
      'gk.copied': 'Key copied',
      'gk.left': 'Time left',
      'gk.expires': 'Expires',
      'gk.expired': 'This key has expired. Reload the page to get a new one.',
      'gk.nohwid.t': 'Open this page from the hub',
      'gk.nohwid.d': 'Keys are bound to a device, so the link has to carry your HWID. Run the loader, press "Copy key link", then paste the link into your browser.',
      'gk.loader': 'Loader',
      'gk.home': 'Home',
      'gk.retry': 'Start over',

      'err.session_expired': 'Your session expired. Start over: copy the link from the hub again.',
      'err.bypass': 'The checkpoint was not counted. Complete the Linkvertise task fully, in this same browser.',
      'err.too_fast': 'You came back too fast. Complete the Linkvertise task to the end.',
      'err.quota': 'Your network already got many keys today. Try tomorrow or get premium.',
      'err.captcha_failed': 'The captcha did not pass. Try again.',
      'err.blacklisted': 'This device is blocked. If this is a mistake, write to us in Discord.',
      'err.bad_hwid': 'The link is broken. Copy it from the hub again.',
      'err.rate_limited': 'Too many requests. Wait a minute.',
      'err.network': 'Cannot reach the server. Check your connection and reload.',
      'err.generic': 'Something went wrong. Reload the page.',
    },
  };

  function store(k, v) {
    try {
      if (v === undefined) return localStorage.getItem(k);
      localStorage.setItem(k, v);
    } catch { /* storage blocked */ }
    return null;
  }

  let lang = store('wk_lang') || ((navigator.language || 'en').toLowerCase().startsWith('ru') ? 'ru' : 'en');
  if (!DICT[lang]) lang = 'en';

  function t(key, vars) {
    let s = (DICT[lang] && DICT[lang][key]) || DICT.en[key] || key;
    if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, v);
    return s;
  }

  const listeners = [];
  function apply() {
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
    document.querySelectorAll('[data-i18n-aria]').forEach((el) => { el.setAttribute('aria-label', t(el.dataset.i18nAria)); });
    document.querySelectorAll('.lang button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.lang === lang)));
    listeners.forEach((fn) => fn(lang));
  }

  function setLang(l) {
    if (!DICT[l]) return;
    lang = l;
    store('wk_lang', l);
    apply();
  }

  let toastTimer;
  function toast(msg) {
    let el = document.querySelector('.toast');
    if (!el) {
      el = document.createElement('div');
      el.className = 'toast';
      el.setAttribute('role', 'status');
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 1800);
  }

  async function copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.lang button').forEach((b) => b.addEventListener('click', () => setLang(b.dataset.lang)));

    const head = document.querySelector('.site-head');
    if (head) {
      const onScroll = () => head.classList.toggle('scrolled', window.scrollY > 8);
      onScroll();
      window.addEventListener('scroll', onScroll, { passive: true });
    }
    const menuBtn = document.querySelector('.menu-btn');
    const nav = document.querySelector('.nav');
    if (menuBtn && nav) {
      menuBtn.addEventListener('click', () => {
        const open = nav.classList.toggle('open');
        menuBtn.setAttribute('aria-expanded', String(open));
      });
      nav.addEventListener('click', (e) => {
        if (e.target.tagName === 'A') { nav.classList.remove('open'); menuBtn.setAttribute('aria-expanded', 'false'); }
      });
    }
    apply();
  });

  window.WK = { t, apply, setLang, onLang: (fn) => listeners.push(fn), get lang() { return lang; }, toast, copy };
})();
