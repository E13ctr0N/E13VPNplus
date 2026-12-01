# E13VPN+

VPN-клиент для Windows с поддержкой VLESS + Reality и NaiveProxy, включая транспорты `xhttp` / `splithttp` через Xray-core.

Построен на Tauri v2, React, sing-box и Xray-core.

<p align="center">
  <img src="screenshots/vpn-connected.png" width="420" alt="E13VPN+ — подключение установлено">
  <img src="screenshots/settings.png" width="420" alt="E13VPN+ — настройки">
</p>

## Отличия от E13VPN

E13VPN+ — расширенная версия базового клиента [E13VPN](https://github.com/E13ctr0N/E13VPN).
Обычные транспорты и NaiveProxy работают через sing-box, а для `xhttp` / `splithttp` используется Xray-core.

Движок выбирается автоматически:

- `xhttp` / `splithttp` → Xray-core;
- `tcp`, `ws`, `http`, `grpc`, `quic`, `httpupgrade` → sing-box;
- `naive+https` / `naive+quic` → NaiveProxy outbound в sing-box.

E13VPN+ стоит выбирать, если сервер использует `xhttp` / `splithttp` или NaiveProxy. Базовый E13VPN подойдёт, когда эти протоколы не нужны и важен меньший размер установщика.

## Возможности

- Proxy-режим: системный HTTP-прокси на случайном локальном порту.
- TUN-режим: системный трафик через виртуальный адаптер WinTUN.
- Поддержка VLESS + Reality и NaiveProxy (`naive+https`, `naive+quic`).
- Шифрование сохранённых конфигураций через Windows DPAPI.
- Импорт совместимых с 3x-ui подписок: обычные и Base64-списки URI.
- Обход VPN по доменам и IP-адресам.
- Правила `geoip:` и `geosite:` с локальным кэшем геоданных.
- Редактирование названия и ссылки сохранённого сервера.
- Обход VPN для отдельных приложений в sing-box и в Xray TUN через локальный sing-box router.
- Индикатор скорости в реальном времени через sing-box Clash API.
- Автоматическое переподключение с увеличивающейся задержкой.
- Автозапуск вместе с Windows.
- Иконка в трее с отображением статуса.
- Тёмная и светлая темы.
- Русский и английский интерфейс.
- Защита от запуска второго экземпляра.

## Proxy и TUN

Обычный запуск открывает приложение с правами текущего пользователя. Proxy работает без повышения прав. Для TUN закройте приложение через «Выход» в трее и запустите его от имени администратора. Ранее выбранный TUN сохраняется в настройках. Автоподключение в этом режиме требует запуска с правами администратора.

## Изменение серверов

Отключите VPN и нажмите «Изменить» рядом с сервером. Можно изменить название и URI. Ссылка скрыта до нажатия «Показать ссылку». При сохранении проверяется формат и отсутствие дублей. Обновлённая ссылка сохраняется через Windows DPAPI.

## Геоправила

Во вкладке «Маршруты» можно добавить `geoip:ru` для IP-адресов страны и `geosite:category-ru` для набора доменов. Сокращение `geosite:ru` преобразуется в `geosite:category-ru`. Правила действуют в выбранной политике «Мимо VPN» или «Только VPN». Код страны состоит из двух латинских букв, имя набора сайтов может содержать латинские буквы, цифры и дефисы.

При первом подключении с геоправилами загружаются необходимые данные. Для sing-box используются наборы [SagerNet GeoIP](https://github.com/SagerNet/sing-geoip/tree/rule-set) и [SagerNet GeoSite](https://github.com/SagerNet/sing-geosite/tree/rule-set). Для Xray используются [v2fly GeoIP](https://github.com/v2fly/geoip/releases) и [Domain List Community](https://github.com/v2fly/domain-list-community/releases). Состав групп зависит от источника. Установленные данные и сведения об источниках хранятся в каталоге `geodata` внутри каталога данных приложения.

Кэш проверяется по SHA-256 и используется повторно без загрузки. Кнопка «Обновить геоданные» обновляет выбранные наборы при отключённом VPN. Если набор отсутствует в источнике или загрузка не удалась, подключение завершается ошибкой. Поддерживается до 32 геоправил. Для проверки GEOIP по имени хоста требуется разрешение DNS.

## Известные ограничения

- `bypass_apps` не поддерживается в Xray Proxy. В Xray TUN обход по приложениям работает через локальный sing-box router.
- Индикатор скорости использует sing-box Clash API и отключён при прямом подключении через Xray.
- В режиме `Xray + TUN` транспорт `xhttp` / `splithttp` обслуживает Xray, а маршруты и DNS — локальный sing-box TUN router. Для маршрута обхода сервера сейчас требуется его IPv4-адрес.
- При импорте подписки сохраняются ссылки на серверы. URL самой подписки пока не сохраняется и автоматически не обновляется. Неподдерживаемые протоколы (`vmess`, `trojan`, `ss`, `hysteria`) пропускаются.
- Для TUN необходим `wintun.dll`, который не хранится в Git. Перед сборкой из чистого клона загрузите его через `scripts/get-wintun.ps1`.
- Для NaiveProxy необходим `libcronet.dll`; скрипт сборки загружает его из официального Windows-архива sing-box.
- UDP через NaiveProxy в TUN по умолчанию блокируется. Для серверов с поддержкой UDP over TCP его можно явно включить параметром `uot=1` в URI.

## Сборка из исходников

Требования:

- Windows 10 или новее;
- Node.js, совместимый с Vite 8 (`^20.19.0 || >=22.12.0`);
- стабильная версия Rust;
- права администратора для запуска и проверки TUN-режима.

Установите зависимости и соберите приложение:

```bash
npm install
npm run tauri build
```

Для сборки из чистого клона загрузите VPN-движки и WinTUN:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\get-engines.ps1
powershell -ExecutionPolicy Bypass -File scripts\get-wintun.ps1
```

`get-engines.ps1` устанавливает закреплённые версии [sing-box 1.14.6](https://github.com/SagerNet/sing-box/releases/tag/v1.14.6) с соответствующей `libcronet.dll` и [Xray-core 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) в `src-tauri/binaries/`. Перед установкой скрипты сверяют SHA-256 архивов и каждого файла. Лицензионные файлы из архивов сохраняются в `licenses/engines/`.

## Технологии

| Компонент | Версия |
| --- | --- |
| Tauri | 2.11 |
| React | 19.2.5 |
| Vite | 8.1.4 |
| TypeScript | 6.0.3 |
| Tailwind CSS | 4.2.4 |
| sing-box | 1.13.x |
| Xray-core | v26.3.27 |

## Проверка

Основные локальные проверки:

```bash
npm run build
npm audit --audit-level=moderate
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
npm run tauri build
```

## Лицензия

MIT
