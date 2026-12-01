import { createContext, useContext, useCallback, ReactNode } from "react";

export type Lang = "ru" | "en";

const translations = {
  // BottomNav
  "nav.vpn": { ru: "VPN", en: "VPN" },
  "nav.routes": { ru: "Маршруты", en: "Routes" },
  "nav.logs": { ru: "Логи", en: "Logs" },
  "nav.settings": { ru: "Настройки", en: "Settings" },

  // VpnScreen
  "vpn.disconnected": { ru: "Отключено", en: "Disconnected" },
  "vpn.connected": { ru: "Подключено", en: "Connected" },
  "vpn.connecting": { ru: "Подключение...", en: "Connecting..." },
  "vpn.disconnecting": { ru: "Отключение...", en: "Disconnecting..." },
  "vpn.reconnecting": { ru: "Переподключение...", en: "Reconnecting..." },
  "vpn.servers": { ru: "Серверы", en: "Servers" },
  "vpn.paste": { ru: "+ Вставить", en: "+ Paste" },
  "vpn.paste_hint": { ru: "вставьте vless://, naive+https:// или ссылку подписки", en: "paste vless://, naive+https://, or a subscription URL" },
  "vpn.store_loading": { ru: "Загрузка списка серверов...", en: "Loading server list..." },
  "vpn.clipboard_empty": { ru: "Буфер обмена пуст", en: "Clipboard is empty" },
  "vpn.server_added": { ru: "Сервер добавлен", en: "Server added" },
  "vpn.server_exists": { ru: "Сервер уже добавлен", en: "Server already exists" },
  "vpn.subscription_loading": { ru: "Загрузка подписки...", en: "Loading subscription..." },
  "vpn.subscription_imported": { ru: "Добавлено серверов", en: "Servers added" },
  "vpn.subscription_empty": { ru: "Поддерживаемые серверы не найдены", en: "No supported servers found" },
  "vpn.clipboard_unsupported": { ru: "Формат ссылки не поддерживается", en: "Unsupported link format" },
  "vpn.import_failed": { ru: "Ошибка импорта", en: "Import failed" },
  "vpn.mode_proxy": { ru: "Прокси", en: "Proxy" },
  "vpn.mode_tun": { ru: "Туннель", en: "Tunnel" },
  "vpn.tun_admin_hint": { ru: "Для туннеля закройте приложение и запустите от имени администратора.", en: "For Tunnel, quit the app and run it as administrator." },
  "vpn.edit": { ru: "Изменить", en: "Edit" },
  "vpn.edit_name": { ru: "Название", en: "Name" },
  "vpn.edit_uri": { ru: "Ссылка сервера", en: "Server URI" },
  "vpn.edit_show": { ru: "Показать ссылку", en: "Show URI" },
  "vpn.edit_hide": { ru: "Скрыть ссылку", en: "Hide URI" },
  "vpn.edit_save": { ru: "Сохранить", en: "Save" },
  "vpn.edit_cancel": { ru: "Отмена", en: "Cancel" },
  "vpn.edit_invalid": { ru: "Проверьте название и ссылку сервера.", en: "Check the name and server URI." },
  "vpn.edit_duplicate": { ru: "Такая ссылка уже есть в списке.", en: "This URI is already in the list." },

  // RoutesScreen
  "routes.sites": { ru: "Мимо VPN (сайты)", en: "Bypass VPN (sites)" },
  "routes.apps": { ru: "Мимо VPN (приложения)", en: "Bypass VPN (apps)" },
  "routes.only_sites": { ru: "Через VPN (сайты)", en: "Use VPN (sites)" },
  "routes.only_apps": { ru: "Через VPN (приложения)", en: "Use VPN (apps)" },
  "routes.policy": { ru: "Политика", en: "Policy" },
  "routes.policy_bypass": { ru: "Мимо VPN", en: "Bypass" },
  "routes.policy_only": { ru: "Только VPN", en: "Only VPN" },
  "routes.empty": { ru: "пусто", en: "empty" },
  "routes.site_placeholder": { ru: "домен, IP/CIDR, geoip:ru, geosite:category-ru", en: "domain, IP/CIDR, geoip:ru, geosite:category-ru" },
  "routes.app_placeholder": { ru: "chrome.exe", en: "chrome.exe" },
  "routes.invalid_entry": { ru: "Неверный формат домена, IP или геоправила", en: "Invalid domain, IP, or geo rule" },
  "routes.geodata_update": { ru: "Обновить геоданные", en: "Update geodata" },
  "routes.geodata_loading": { ru: "Загрузка геоданных…", en: "Downloading geodata…" },
  "routes.geodata_done": { ru: "Геоданные обновлены.", en: "Geodata updated." },
  "routes.geodata_failed": { ru: "Не удалось обновить геоданные. Отключите VPN и проверьте доступ к источникам.", en: "Could not update geodata. Disconnect the VPN and check access to the data sources." },

  // LogsScreen
  "logs.empty": { ru: "логов пока нет", en: "no logs yet" },
  "logs.auto_scroll": { ru: "Автопрокрутка", en: "Auto-scroll" },

  // SettingsScreen
  "settings.general": { ru: "Основные", en: "General" },
  "settings.appearance": { ru: "Внешний вид", en: "Appearance" },
  "settings.autostart": { ru: "Автозапуск", en: "Autostart" },
  "settings.autostart_desc": { ru: "Запускать с Windows", en: "Launch with Windows" },
  "settings.autostart_failed": { ru: "Не удалось изменить автозапуск Windows", en: "Could not change Windows autostart" },
  "settings.language": { ru: "Язык", en: "Language" },
  "settings.auto_reconnect": { ru: "Автопереподключение", en: "Auto-reconnect" },
  "settings.auto_reconnect_desc": { ru: "При обрыве соединения", en: "On connection drop" },
  "settings.auto_connect_start": { ru: "Автоподключение", en: "Auto-connect" },
  "settings.auto_connect_start_desc": { ru: "Только при автозапуске Windows", en: "Only from Windows autostart" },
  "settings.proxy_system": { ru: "Windows proxy", en: "Windows proxy" },
  "settings.proxy_system_desc": { ru: "Включать системный proxy", en: "Enable system proxy" },
  "settings.proxy_random_port": { ru: "Случайный порт", en: "Random port" },
  "settings.proxy_random_port_desc": { ru: "Новый локальный порт при старте", en: "New local port on start" },
  "settings.proxy_fixed_port": { ru: "Порт proxy", en: "Proxy port" },
  "settings.proxy_fixed_port_desc": { ru: "Используется когда случайный порт выключен", en: "Used when random port is off" },
  "settings.scale": { ru: "Масштаб", en: "Scale" },
  "settings.theme": { ru: "Тема", en: "Theme" },
  "settings.theme_dark": { ru: "Тёмная", en: "Dark" },
  "settings.theme_light": { ru: "Светлая", en: "Light" },

  // Tray
  "tray.show": { ru: "Показать", en: "Show" },
  "tray.quit": { ru: "Выход", en: "Quit" },
} as const;

type Key = keyof typeof translations;

interface I18nContextType {
  lang: Lang;
  setLang: (lang: Lang) => void;
  t: (key: Key) => string;
}

const I18nContext = createContext<I18nContextType>(null!);

export function I18nProvider({ lang, setLang, children }: { lang: Lang; setLang: (l: Lang) => void; children: ReactNode }) {
  const t = useCallback((key: Key) => translations[key]?.[lang] ?? key, [lang]);

  return (
    <I18nContext.Provider value={{ lang, setLang, t }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useT() {
  const ctx = useContext(I18nContext);
  return ctx.t;
}

export function useI18n() {
  return useContext(I18nContext);
}
