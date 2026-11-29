# Waraku Hub — сайт и ключ-система

Сайт скрипт-хаба Waraku Hub: лендинг (RU/EN), страница получения ключа, публичный API для лоадера и админ-панель.

## Как работает ключ

1. Лоадер (`lua/loader.lua`) получает HWID устройства. По кнопке **Copy key link** он копирует ссылку `https://ваш-сайт/getkey?hwid=<HWID>`.
2. На `/getkey` пользователь проходит **Cloudflare Turnstile**. Токен капчи проверяет сервер.
3. Затем пользователь проходит **N чекпоинтов Linkvertise** (`CHECKPOINTS`, от 1 до 5). Чекпоинт засчитывается только если:
   - есть подписанная cookie-сессия, она живёт 30 минут и привязана к IP;
   - для динамических ссылок совпадает одноразовый токен чекпоинта;
   - прошло не меньше `LINKVERTISE_MIN_SECONDS` секунд;
   - `?hash=` проходит проверку **Linkvertise Anti-Bypassing API** (если задан `LINKVERTISE_API_TOKEN`).
4. Выдаётся ключ вида `WARAKU-XXXX-XXXX-XXXX-XXXX` на `KEY_DURATION_HOURS` (24 ч), **привязанный к HWID**. Если у устройства уже есть действующий ключ, сайт показывает его, а не выдаёт новый.
5. Лоадер проверяет ключ через `GET /api/v1/key/validate?key=&hwid=` и сохраняет его в `WarakuHub/key.txt`.

Защита от фарма ключей: не больше `MAX_KEYS_PER_IP_PER_DAY` бесплатных ключей с одного IP за сутки, rate-limit на всех эндпоинтах, чёрный список HWID. IP хранятся только в виде HMAC-хеша.

## Запуск

Нужен Node.js 22.13 или новее (используется встроенный `node:sqlite`).

```bash
npm install
cp .env.example .env   # заполнить
npm start              # http://localhost:3000
npm test
```

Без настроек сайт работает в режиме разработки: Turnstile использует тестовые ключи Cloudflare, а Linkvertise заменён локальной страницей-заглушкой. С `NODE_ENV=production` сервер не запустится, пока не заданы `SESSION_SECRET`, `ADMIN_PASSWORD`, `TURNSTILE_SECRET_KEY` и Linkvertise.

## Настройка сервисов

**Cloudflare Turnstile**: Cloudflare Dashboard → Turnstile → Add site, домен вашего сайта. Site key вставить в `TURNSTILE_SITE_KEY`, Secret key в `TURNSTILE_SECRET_KEY`.

**Linkvertise**, вариант A (рекомендуется): `LINKVERTISE_USER_ID` = ваш ID издателя. Для каждого чекпоинта генерируется динамическая ссылка с одноразовым токеном.
Вариант B: создать по одной ссылке на чекпоинт с целью `https://ваш-сайт/getkey/callback` и перечислить их через запятую в `LINKVERTISE_LINKS`.
В обоих случаях включите Anti-Bypassing в кабинете Linkvertise и задайте токен в `LINKVERTISE_API_TOKEN`.

**За Cloudflare-прокси / nginx** поставьте `TRUST_PROXY=1`, чтобы сервер видел реальный IP пользователя (`CF-Connecting-IP`).

## Лоадер

Сайт отдаёт лоадер по адресу `/loader.lua`, в нём уже подставлены адрес сайта, `SCRIPT_URL` и Discord:

```lua
loadstring(game:HttpGet("https://ваш-сайт/loader.lua"))()
```

После проверки ключа лоадер запускает основной скрипт из `SCRIPT_URL`. Данные ключа лежат в `getgenv().WarakuHub`.

## API

| Метод | Путь | Описание |
|---|---|---|
| GET/POST | `/api/v1/key/validate?key=&hwid=` | `{ valid, status, type, expiresAt, remainingSeconds }`. Статусы: `valid`, `invalid`, `expired`, `revoked`, `hwid_mismatch`, `blacklisted` |
| GET | `/api/v1/key/link?hwid=` | ссылка на получение ключа |
| GET | `/api/v1/info` | название, loadstring, Discord, параметры ключа |
| GET | `/api/v1/stats` | активные ключи, выдано за сутки |
| GET | `/api/v1/games`, `/api/v1/changelog` | данные лендинга из `data/*.json` |

## Админ-панель (`/admin`)

Вход по `ADMIN_PASSWORD`. Внутри: статистика и воронка за 24 часа, поиск и фильтры по ключам, отзыв, удаление и сброс HWID, создание премиум-ключей (на N дней или навсегда, срок идёт с первого запуска), чёрный список HWID и текущая конфигурация.

## Контент

Список игр и changelog лежат в `data/games.json` и `data/changelog.json`, перезапуск сервера не нужен. Тексты лендинга на двух языках находятся в `public/assets/js/i18n.js`.

## Структура

```
server/            Express-приложение
  routes/keyflow.js  капча → чекпоинты → ключ
  routes/api.js      публичный API и /loader.lua
  routes/admin.js    API админки
  lib/keys.js        логика ключей, HWID, статистика
  lib/verify.js      Turnstile, Linkvertise anti-bypass, ссылки
public/            лендинг, /getkey, /admin
lua/loader.lua     лоадер с окном ввода ключа
data/              games.json, changelog.json, база SQLite
test/              интеграционные тесты всей цепочки
```
