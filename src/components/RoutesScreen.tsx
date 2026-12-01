import { useState, useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useT } from "../i18n";
import { getVpnStore, queueVpnStoreSave } from "../store";

type RoutePolicy = "bypass" | "only_vpn";

export function RoutesScreen() {
  const t = useT();
  const [bypass, setBypass] = useState<string[]>([]);
  const [bypassApps, setBypassApps] = useState<string[]>([]);
  const [routePolicy, setRoutePolicy] = useState<RoutePolicy>("bypass");
  const [inputSites, setInputSites] = useState("");
  const [inputApps, setInputApps] = useState("");
  const [siteError, setSiteError] = useState("");
  const [updatingGeodata, setUpdatingGeodata] = useState(false);
  const [geodataStatus, setGeodataStatus] = useState("");
  const [storeReady, setStoreReady] = useState(false);
  const sitesRef = useRef<HTMLInputElement>(null);
  const appsRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    getVpnStore().then(async (store) => {
      const rawBypass = (await store.get<string[]>("routes_bypass")) ?? [];
      const rawApps = (await store.get<string[]>("routes_bypass_apps")) ?? [];
      const savedPolicy = (await store.get<RoutePolicy>("routes_policy")) ?? "bypass";
      // Мигрируем старые записи: нормализация + дедупликация (.ru → ru)
      const normalized: string[] = [];
      for (const entry of rawBypass) {
        try {
          const [norm, valid] = await invoke<[string, boolean]>("validate_route", { entry });
          if (valid && !normalized.includes(norm)) normalized.push(norm);
        } catch { /* skip invalid */ }
      }
      setBypass(normalized);
      setBypassApps(rawApps);
      setRoutePolicy(savedPolicy);
      setStoreReady(true);
    });
  }, []);

  useEffect(() => {
    if (!storeReady) return;
    void queueVpnStoreSave(async (store) => {
      await store.set("routes_bypass", bypass);
      await store.set("routes_bypass_apps", bypassApps);
      await store.set("routes_policy", routePolicy);
    }).catch((error) => console.error("Failed to save routes:", error));
  }, [bypass, bypassApps, routePolicy, storeReady]);

  async function addSite() {
    const raw = inputSites.trim();
    if (!raw) return;
    setSiteError("");
    try {
      const [norm, valid] = await invoke<[string, boolean]>("validate_route", { entry: raw });
      if (!valid) {
        setSiteError(t("routes.invalid_entry"));
        return;
      }
      setBypass((prev) => (prev.includes(norm) ? prev : [...prev, norm]));
      setInputSites("");
    } catch {
      setSiteError(t("routes.invalid_entry"));
    }
    sitesRef.current?.focus();
  }

  async function updateGeodata() {
    if (updatingGeodata) return;
    setUpdatingGeodata(true);
    setGeodataStatus("");
    try {
      await invoke("update_geodata", { entries: bypass });
      setGeodataStatus(t("routes.geodata_done"));
    } catch {
      setGeodataStatus(t("routes.geodata_failed"));
    } finally {
      setUpdatingGeodata(false);
    }
  }

  function addApp() {
    const val = inputApps.trim().toLowerCase();
    if (!val) return;
    setBypassApps((prev) => (prev.includes(val) ? prev : [...prev, val]));
    setInputApps("");
    appsRef.current?.focus();
  }

  return (
    <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
      <div
        style={{
          height: "34px",
          borderBottom: "1px solid var(--color-border)",
          background: "var(--color-surface)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "0 10px",
          flexShrink: 0,
        }}
      >
        <span
          style={{
            fontSize: "9px",
            letterSpacing: "0.12em",
            color: "var(--color-text-muted)",
            textTransform: "uppercase",
          }}
        >
          {t("routes.policy")}
        </span>
        <PolicySelector value={routePolicy} onChange={setRoutePolicy} />
      </div>

      {/* Two-column list */}
      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
        <RouteColumn
          title={t(routePolicy === "only_vpn" ? "routes.only_sites" : "routes.sites")}
          accent="var(--color-text-muted)"
          entries={bypass}
          onRemove={(i) => setBypass((prev) => prev.filter((_, idx) => idx !== i))}
          emptyText={t("routes.empty")}
        />
        <div style={{ width: "1px", background: "var(--color-border)", flexShrink: 0 }} />
        <RouteColumn
          title={t(routePolicy === "only_vpn" ? "routes.only_apps" : "routes.apps")}
          accent="var(--color-text-muted)"
          entries={bypassApps}
          onRemove={(i) => setBypassApps((prev) => prev.filter((_, idx) => idx !== i))}
          emptyText={t("routes.empty")}
        />
      </div>

      {/* Input area */}
      {bypass.some((entry) => entry.startsWith("geoip:") || entry.startsWith("geosite:")) && (
        <div style={{ padding: "6px 12px", fontSize: "10px" }}>
          <button type="button" disabled={!storeReady || updatingGeodata} onClick={() => void updateGeodata()}>
            {t(updatingGeodata ? "routes.geodata_loading" : "routes.geodata_update")}
          </button>
          {geodataStatus && <p role="status">{geodataStatus}</p>}
        </div>
      )}
      <div
        style={{
          borderTop: "1px solid var(--color-border)",
          padding: "8px 12px",
          background: "var(--color-surface)",
          flexShrink: 0,
          display: "flex",
          flexDirection: "column",
          gap: "6px",
        }}
      >
        {/* Sites input */}
        <InputRow
          inputRef={sitesRef}
          value={inputSites}
          onChange={(v) => { setInputSites(v); setSiteError(""); }}
          onAdd={addSite}
          placeholder={t("routes.site_placeholder")}
          color="var(--color-text-muted)"
          error={siteError}
        />
        {/* Apps input */}
        <InputRow
          inputRef={appsRef}
          value={inputApps}
          onChange={setInputApps}
          onAdd={addApp}
          placeholder={t("routes.app_placeholder")}
          color="var(--color-text-muted)"
        />
      </div>
    </div>
  );
}

function PolicySelector({
  value,
  onChange,
}: {
  value: RoutePolicy;
  onChange: (v: RoutePolicy) => void;
}) {
  const t = useT();
  const options: { value: RoutePolicy; label: string }[] = [
    { value: "bypass", label: t("routes.policy_bypass") },
    { value: "only_vpn", label: t("routes.policy_only") },
  ];

  return (
    <div style={{ display: "flex", gap: "2px" }}>
      {options.map((opt) => (
        <button
          key={opt.value}
          onClick={() => onChange(opt.value)}
          style={{
            padding: "3px 8px",
            fontSize: "9px",
            fontWeight: 500,
            fontFamily: "var(--font-system)",
            borderRadius: "var(--radius-sm)",
            border: "none",
            background: value === opt.value ? "var(--color-surface-hover)" : "transparent",
            color: value === opt.value ? "var(--color-text-secondary)" : "var(--color-text-dim)",
            cursor: "pointer",
            transition: "background 0.15s, color 0.15s",
          }}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

function InputRow({
  inputRef,
  value,
  onChange,
  onAdd,
  placeholder,
  color,
  error,
}: {
  inputRef: React.RefObject<HTMLInputElement | null>;
  value: string;
  onChange: (v: string) => void;
  onAdd: () => void;
  placeholder: string;
  color: string;
  error?: string;
}) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "2px" }}>
      <div style={{ display: "flex", gap: "6px" }}>
        <input
          ref={inputRef}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && onAdd()}
          placeholder={placeholder}
          style={{
            flex: 1,
            height: "30px",
            background: "var(--color-surface-hover)",
            border: `1px solid ${error ? "#e53935" : "var(--color-border)"}`,
            borderRadius: "var(--radius-sm)",
            color: "var(--color-text)",
            fontFamily: "var(--font-system)",
            fontSize: "11px",
            padding: "0 8px",
            outline: "none",
            userSelect: "text",
          }}
          onFocus={(e) => (e.currentTarget.style.borderColor = error ? "#e53935" : color)}
          onBlur={(e) => (e.currentTarget.style.borderColor = error ? "#e53935" : "var(--color-border)")}
        />
        <button
          onClick={onAdd}
          style={{
            width: "30px",
            height: "30px",
            border: "none",
            borderRadius: "var(--radius-sm)",
            background: "var(--color-text-muted)",
            color: "var(--color-btn-text)",
            cursor: "pointer",
            fontFamily: "var(--font-system)",
            fontSize: "16px",
            fontWeight: 600,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            flexShrink: 0,
            transition: "opacity 0.1s",
          }}
          onMouseEnter={(e) => (e.currentTarget.style.opacity = "0.8")}
          onMouseLeave={(e) => (e.currentTarget.style.opacity = "1")}
        >
          +
        </button>
      </div>
      {error && (
        <span style={{ fontSize: "9px", color: "#e53935", padding: "0 2px" }}>{error}</span>
      )}
    </div>
  );
}

function RouteColumn({
  title,
  accent,
  entries,
  onRemove,
  emptyText,
}: {
  title: string;
  accent: string;
  entries: string[];
  onRemove: (i: number) => void;
  emptyText: string;
}) {
  return (
    <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
      <div
        style={{
          padding: "6px 10px",
          fontSize: "9px",
          letterSpacing: "0.12em",
          color: accent,
          borderBottom: "1px solid var(--color-border)",
          background: "var(--color-surface)",
          flexShrink: 0,
        }}
      >
        {title}
      </div>

      <div style={{ flex: 1, overflowY: "auto", padding: "2px 0" }}>
        {entries.length === 0 ? (
          <div
            style={{
              padding: "16px 10px",
              fontSize: "10px",
              color: "var(--color-text-muted)",
              opacity: 0.5,
              textAlign: "center",
            }}
          >
            {emptyText}
          </div>
        ) : (
          entries.map((entry, i) => (
            <RouteEntry key={i} value={entry} onRemove={() => onRemove(i)} />
          ))
        )}
      </div>
    </div>
  );
}

function RouteEntry({ value, onRemove }: { value: string; onRemove: () => void }) {
  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        padding: "4px 8px 4px 10px",
        gap: "4px",
      }}
      onMouseEnter={(e) =>
        ((e.currentTarget as HTMLDivElement).style.background = "var(--color-surface-hover)")
      }
      onMouseLeave={(e) =>
        ((e.currentTarget as HTMLDivElement).style.background = "transparent")
      }
    >
      <span
        style={{
          flex: 1,
          fontSize: "11px",
          color: "var(--color-text-muted)",
          overflow: "hidden",
          textOverflow: "ellipsis",
          whiteSpace: "nowrap",
        }}
      >
        {value}
      </span>
      <button
        onClick={onRemove}
        style={{
          width: "16px",
          height: "16px",
          border: "none",
          background: "transparent",
          color: "var(--color-text-muted)",
          cursor: "pointer",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          flexShrink: 0,
          padding: 0,
          borderRadius: "2px",
          transition: "color 0.1s",
        }}
        onMouseEnter={(e) => (e.currentTarget.style.color = "var(--color-text-tertiary)")}
        onMouseLeave={(e) => (e.currentTarget.style.color = "var(--color-text-muted)")}
      >
        <svg width="7" height="7" viewBox="0 0 7 7" fill="none">
          <line x1="1" y1="1" x2="6" y2="6" stroke="currentColor" strokeWidth="1.5" />
          <line x1="6" y1="1" x2="1" y2="6" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      </button>
    </div>
  );
}
