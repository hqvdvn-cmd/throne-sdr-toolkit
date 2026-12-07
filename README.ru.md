# throne-sdr-toolkit

[English](README.md) | [Русский](README.ru.md)

CLI-инструмент для Windows на Node.js 22.13+ ESM без внешних npm-зависимостей (использует встроенный `node:sqlite`). Скачивает актуальные подсети Valve Steam Datagram Relay (SDR), измеряет узлы VLESS и Hysteria2 через изолированный экземпляр `sing-box` на физическом сетевом интерфейсе, собирает конфиги split-tunneling для `sing-box 1.14+` и записывает проверенные профили напрямую в базу `Throne 1.4.5+` (`throne.db`).

> **Дисклеймер:** независимый проект сообщества. Проект не связан с Valve Corporation, SagerNet (`sing-box`) и разработчиками Throne.

## Требования

- **ОС:** Windows 10/11 (PowerShell / cmd)
- **Node.js:** `>= 22.13.0` (используются встроенные `node:sqlite` без флагов, `node:util` `parseArgs` и `node:test`, внешние пакеты не нужны)
- **sing-box:** `>= 1.14.0` (нужен для компиляции `valve-sdr.srs`, запуска `bench`, проверки конфигов в `build` и верификации в `throne`)
- **Throne:** `>= 1.4.5` (опционально; требуется только для команды `throne`)

## Быстрый старт

### 1. Скачайте официальные бинарники

Скачайте официальные релизы и распакуйте их в `./runtime/` (каталог добавлен в `.gitignore`), либо держите `sing-box.exe` в `PATH`:

- **sing-box:** скачайте сборку Windows amd64 на [SagerNet/sing-box Releases](https://github.com/SagerNet/sing-box/releases) и положите `sing-box.exe` в `runtime/sing-box/sing-box.exe` (либо передайте `--sing-box` / `THRONE_SDR_SINGBOX`).
- **Throne:** скачайте сборку для Windows на [throneproj/Throne Releases](https://github.com/throneproj/Throne/releases) и распакуйте в `runtime/Throne/` так, чтобы `Throne.exe` находился в `runtime/Throne/` или `runtime/Throne/Throne/` (либо передайте `--throne-dir` / `THRONE_SDR_THRONE_DIR`).

### 2. Подготовьте список узлов

Скопируйте `examples/nodes.example.txt` в `nodes.txt` (в `.gitignore`) и вставьте свои ссылки `vless://` (TCP + Reality/TLS) или `hysteria2://` / `hy2://`. Парсер автоматически распознаёт и обычный список (по одной ссылке на строку, строки с `#` пропускаются), и base64-подписку.

```powershell
Copy-Item examples/nodes.example.txt nodes.txt
```

Если вы переходите со старого NekoBox 4.x, можно указать его каталог `config/` напрямую вместо `nodes.txt`:

```powershell
node src/cli.mjs bench --nekobox-dir path/to/nekoray/config --group my-group
```

### 3. Настройте маршрутизацию (опционально)

В дефолтной конфигурации напрямую идут LAN/RFC1918, подсети Valve SDR и базовые процессы Steam/Valve (`deadlock.exe`, `cs2.exe`, `dota2.exe`, `steam.exe`, `steamwebhelper.exe`). Трафик Discord (`discord.exe` и домены Discord) направляется в пул с минимальным UDP-джиттером. Прямой DNS по умолчанию — `1.1.1.1`, удалённый DNS — DoH `1.1.1.1` через прокси.

Чтобы добавить свои процессы, домены, оверлейные подсети (например, Tailscale `100.64.0.0/10`) или regex-фильтры узлов, скопируйте пример в `routing.config.json` (в `.gitignore`):

```powershell
Copy-Item examples/routing.example.json routing.config.json
```

Для опционального регионального RU split-tunneling (`geosite-category-ru`, `geoip-ru`, домены `.ru/.su/.xn--p1ai`, прямой DNS `77.88.8.8`):

```powershell
Copy-Item examples/routing.ru.example.json routing.config.json
```

> **Примечание о `ruleSets`:** пользовательские локальные и сторонние `ruleSets` применяются в сгенерированных `singbox-*.json`. Нативные `route_profiles` в Throne ожидают встроенные теги (`geosite-*` / `geoip-*`) или URL.

### 4. Запустите пайплайн

Запуск всех четырёх этапов подряд:

```powershell
npm run all
```

Либо пошагово:

```powershell
npm run valve
npm run bench -- --input nodes.txt
npm run build -- --input nodes.txt
npm run throne -- --input nodes.txt
```

Готовые конфиги, ссылки для импорта и локальный гайд `throne-setup-guide.md` сохраняются в `generated/` (в `.gitignore`).

## Как устроен пайплайн

1. **Valve SDR L3 TUN bypass (`valve`)**
   Запрашивает Steam Web API `ISteamApps/GetSDRConfig/v1` для Deadlock (`1422450`), CS2 (`730`) и Dota 2 (`570`), группирует IPv4-адреса релеев в `/24`, объединяет их с базовыми префиксами Valve AS32590, схлопывает смежные подсети и компилирует `generated/valve-sdr.srs` через `sing-box rule-set compile`. На этапах `build` и `throne` эти префиксы попадают в `route_exclude_address` у TUN, поэтому игровой трафик обходит виртуальный интерфейс на уровне L3.
2. **Изолированный бенчмарк при активном TUN (`bench`)**
   Определяет физический IPv4-адаптер Ethernet или Wi-Fi и запускает временный процесс `sing-box`, привязанный к нему через `bind_interface` и `inet4_bind_address`. Каждый кандидат получает отдельный локальный SOCKS5-порт (`127.0.0.1:29800+`), что позволяет тестировать узлы без остановки активного VPN или TUN-клиента.
3. **Замер WebRTC/Discord UDP, HTTPS и скорости (`bench`)**
   Для каждого узла выполняются 4 HTTPS TTFB-запроса (`one.one.one.one/cdn-cgi/trace`), 16 STUN Binding-пакетов по 1200 байт через SOCKS5 UDP (`stun.l.google.com:19302`) для оценки потерь, p95 RTT и джиттера, а затем последовательная загрузка 5 МБ (`speed.cloudflare.com/__down`) для доступных узлов. Узлы ранжируются отдельно по общей скорости (`generalScore`) и по стабильности голосового UDP (`discordScore`).
4. **Сборка конфигов и запись в `throne.db` (`build`, `throne`)**
   Генерируются `singbox-gaming.json` (быстрые узлы + отдельный `discord-auto` по минимальному джиттеру + резервные VLESS XUDP) и `singbox-work.json` (топ VLESS XUDP для стабильного TCP), оба проверяются командой `sing-box check`. Команда `throne` в одной SQLite-транзакции записывает управляемую группу, нативный `AutoSelector`, full-config профили, маршрут Valve L3 и настройки TUN/DNS в `config/throne.db`, затем проверяет изолированную копию базы через `Throne.exe -dump-configs` и `sing-box check`.

## Справка по CLI

### Команды

| Команда | Скрипт | Назначение |
|---|---|---|
| `valve` | `npm run valve` | Скачать актуальные Valve SDR релеи и скомпилировать `valve-sdr.srs` |
| `bench` | `npm run bench` | Протестировать узлы через изолированный `sing-box` |
| `build` | `npm run build` | Собрать и проверить `singbox-gaming.json`, `singbox-work.json`, ссылки и гайд |
| `throne` | `npm run throne` | Установить профили, `AutoSelector` и правила маршрутизации в `throne.db` |
| `all` | `npm run all` | Выполнить `valve` -> `bench` -> `build` -> `throne` |
| `check-leaks` | `npm run check-leaks` | Проверить файлы репозитория на реальные URI, UUID, локальные пути, почты и публичные IPv4 |

### Флаги

| Флаг | Короткий | Назначение |
|---|---|---|
| `--input <path>` | `-i` | Файл со списком URI (plain text или base64-подписка) |
| `--nekobox-dir <dir>` | | Каталог `config/` от NekoBox 4.x |
| `--group <name>` | `-g` | Фильтр по имени группы NekoBox (без флага читаются все группы) |
| `--config <path>` | `-c` | JSON-конфиг маршрутизации (по умолчанию `./routing.config.json`, если есть) |
| `--sing-box <path>` | | Путь к `sing-box.exe` (по умолчанию поиск в `./runtime/` и `PATH`) |
| `--throne-dir <dir>` | | Каталог Throne с `Throne.exe` |
| `--out <dir>` | `-o` | Каталог для выходных файлов (по умолчанию `./generated`) |
| `--direct-dns <ip>` | | Переопределить прямой DNS-сервер (по умолчанию `1.1.1.1`) |
| `--include <regex>` | | Оставить только узлы, имя которых совпадает с regex (можно повторять) |
| `--exclude <regex>` | | Исключить узлы по regex (можно повторять) |
| `--top <n>` | | Максимум узлов в каждом пуле (Discord, General, VLESS; 1–50, по умолчанию `5`) |
| `--help` | `-h` | Показать справку |

### Переменные окружения

| Переменная | Аналог флага |
|---|---|
| `THRONE_SDR_INPUT` | `--input` |
| `THRONE_SDR_NEKOBOX_DIR` | `--nekobox-dir` |
| `THRONE_SDR_CONFIG` | `--config` |
| `THRONE_SDR_SINGBOX` | `--sing-box` |
| `THRONE_SDR_THRONE_DIR` | `--throne-dir` |
| `THRONE_SDR_OUT` | `--out` |
| `THRONE_SDR_EXTRA_DENYLIST` | Дополнительные стоп-слова через запятую для `check-leaks` |

## Безопасность и защита от утечек

- Локальные списки узлов (`nodes.txt`), пользовательский конфиг (`routing.config.json`), бинарники (`runtime/`), сгенерированные файлы (`generated/`), базы SQLite (`*.db*`) и `.env` исключены через `.gitignore`.
- Перед коммитом или публикацией запускайте `npm run check-leaks`. Проверка сканирует все неигнорируемые файлы репозитория на учётные данные прокси, реальные UUID, локальные пути, личные адреса почты и публичные IPv4 вне RFC 5737, RFC 1918, RFC 6598, списка публичных DNS и префиксов Valve AS32590 в `src/valve-sdr.mjs`.
- Запуск локальных юнит-тестов: `npm test`.

## Лицензия

[MIT](LICENSE)
