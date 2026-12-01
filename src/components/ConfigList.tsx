import { useEffect, useState } from "react";
import { useT } from "../i18n";

export interface VlessConfig {
  id: string;
  name: string;
  uri: string;
}

export function parseConfigHost(uri: string): string {
  try {
    if (uri.startsWith("vless://")) {
      const s = uri.replace("vless://", "");
      const afterAt = s.split("@")[1] ?? "";
      const hostPort = afterAt.split("?")[0] ?? "";
      return hostPort.replace(/:\d+$/, "");
    }
    if (uri.startsWith("naive+https://") || uri.startsWith("naive+quic://")) {
      const parsed = new URL(uri.replace(/^naive\+/, ""));
      return parsed.hostname;
    }
  } catch {
    // fall through
  }
  return "";
}

interface ConfigListProps {
  configs: VlessConfig[];
  activeId: string | null;
  connected: boolean;
  onSelect: (id: string) => void;
  onRemove: (id: string) => void;
  onEdit: (id: string, name: string, uri: string) => Promise<"invalid" | "duplicate" | null>;
  onPaste: () => void;
  pasteDisabled?: boolean;
  status?: string;
}

export function ConfigList({
  configs,
  activeId,
  connected,
  onSelect,
  onRemove,
  onEdit,
  onPaste,
  pasteDisabled = false,
  status = "",
}: ConfigListProps) {
  const t = useT();
  const [confirmId, setConfirmId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editUri, setEditUri] = useState("");
  const [showUri, setShowUri] = useState(false);
  const [editError, setEditError] = useState<"invalid" | "duplicate" | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (connected) {
      setEditingId(null);
      setEditUri("");
      setShowUri(false);
    }
  }, [connected]);

  async function saveEdit() {
    if (!editingId || saving || connected) return;
    setSaving(true);
    const error = await onEdit(editingId, editName, editUri);
    setSaving(false);
    if (error) setEditError(error);
    else {
      setEditingId(null);
      setEditUri("");
      setShowUri(false);
    }
  }

  if (editingId && !connected) {
    return (
      <form onSubmit={(event) => { event.preventDefault(); void saveEdit(); }}
        style={{ flex: 1, display: "flex", flexDirection: "column", gap: "6px", overflowY: "auto" }}>
        <label>{t("vpn.edit_name")} <input value={editName} disabled={saving} onChange={(e) => setEditName(e.currentTarget.value)} /></label>
        <label>{t("vpn.edit_uri")} <input type={showUri ? "text" : "password"} value={editUri} disabled={saving} autoComplete="off" onChange={(e) => setEditUri(e.currentTarget.value)} /></label>
        <button type="button" disabled={saving} onClick={() => setShowUri((value) => !value)}>{t(showUri ? "vpn.edit_hide" : "vpn.edit_show")}</button>
        {editError && <span role="alert">{t(editError === "duplicate" ? "vpn.edit_duplicate" : "vpn.edit_invalid")}</span>}
        <button type="submit" disabled={saving}>{t("vpn.edit_save")}</button>
        <button type="button" disabled={saving} onClick={() => { setEditingId(null); setEditUri(""); setShowUri(false); }}>{t("vpn.edit_cancel")}</button>
      </form>
    );
  }
  return (
    <div style={{ flex: 1, display: "flex", flexDirection: "column", gap: "6px", overflow: "hidden" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "4px" }}>
        <span style={{ fontSize: "9px", textTransform: "uppercase", letterSpacing: "1.5px", color: "var(--color-text-muted)", fontWeight: 600 }}>
          {t("vpn.servers")}
        </span>
        <button
          type="button"
          disabled={pasteDisabled}
          onClick={onPaste}
          style={{
            fontSize: "9px",
            color: configs.length === 0 ? "var(--color-success-text)" : "var(--color-text-muted)",
            cursor: pasteDisabled ? "wait" : "pointer",
            padding: "2px 8px",
            borderRadius: "3px",
            border: "none",
            background: "transparent",
            fontFamily: "var(--font-system)",
            opacity: pasteDisabled ? 0.45 : 1,
            transition: "color 0.3s, opacity 0.15s",
          }}
          onMouseEnter={(e) => {
            if (!pasteDisabled) e.currentTarget.style.background = "var(--color-surface-hover)";
          }}
          onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; }}
        >
          {t("vpn.paste")}
        </button>
      </div>

      {status && (
        <div
          title={status}
          style={{
            minHeight: "14px",
            fontSize: "9px",
            lineHeight: "14px",
            color: "var(--color-text-muted)",
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}
        >
          {status}
        </div>
      )}

      <div style={{ flex: 1, overflowY: "auto", display: "flex", flexDirection: "column", gap: "2px" }}>
        {configs.length === 0 ? (
          <div style={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center" }}>
            <span style={{ fontSize: "10px", color: "var(--color-text-dim)" }}>{t("vpn.paste_hint")}</span>
          </div>
        ) : (
          configs.map((cfg) => {
            const isActive = cfg.id === activeId;
            const isConnected = isActive && connected;
            const isDimmed = connected && !isActive;

            return (
              <div
                key={cfg.id}
                onClick={() => !connected && onSelect(cfg.id)}
                className="cfg-row"
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                  padding: "9px 10px",
                  borderRadius: "6px",
                  cursor: connected ? "default" : "pointer",
                  background: isActive ? (isConnected ? "var(--color-surface-active)" : "var(--color-surface)") : "transparent",
                  opacity: isDimmed ? 0.4 : 1,
                  transition: "background 0.1s, opacity 0.3s",
                }}
                onMouseEnter={(e) => {
                  if (!connected && !isActive) e.currentTarget.style.background = "var(--color-surface)";
                  const btn = e.currentTarget.querySelector<HTMLElement>(".remove-btn");
                  if (btn && confirmId !== cfg.id) btn.style.opacity = "1";
                }}
                onMouseLeave={(e) => {
                  if (!isActive) e.currentTarget.style.background = "transparent";
                  const btn = e.currentTarget.querySelector<HTMLElement>(".remove-btn");
                  if (btn && confirmId !== cfg.id) btn.style.opacity = "0";
                  setConfirmId(null);
                }}
              >
                <div style={{
                  width: "5px", height: "5px", borderRadius: "50%", flexShrink: 0,
                  background: isConnected ? "var(--color-accent)" : isActive ? "var(--color-text-tertiary)" : "var(--color-text-ghost)",
                  transition: "background 0.3s",
                }} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{
                    fontSize: "11px", fontWeight: 500,
                    color: isConnected ? "var(--color-text-primary)" : isActive ? "var(--color-text-secondary)" : "var(--color-text-muted)",
                    overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", transition: "color 0.3s",
                  }}>
                    {cfg.name}
                  </div>
                  <div style={{
                    fontSize: "9px", fontFamily: "var(--font-mono)", marginTop: "1px",
                    color: isConnected ? "var(--color-text-muted)" : isActive ? "var(--color-text-dim)" : "var(--color-text-ghost)",
                    transition: "color 0.3s",
                  }}>
                    {parseConfigHost(cfg.uri)}
                  </div>
                </div>
                {!connected && (
                  <button type="button" onClick={(event) => {
                    event.stopPropagation();
                    setEditingId(cfg.id);
                    setEditName(cfg.name);
                    setEditUri(cfg.uri);
                    setEditError(null);
                    setShowUri(false);
                  }}>{t("vpn.edit")}</button>
                )}
                {!connected && (
                  <div
                    className="remove-btn"
                    onClick={(e) => {
                      e.stopPropagation();
                      if (confirmId === cfg.id) {
                        onRemove(cfg.id);
                        setConfirmId(null);
                      } else {
                        setConfirmId(cfg.id);
                      }
                    }}
                    style={{
                      width: "18px", height: "18px", borderRadius: "4px",
                      display: "flex", alignItems: "center", justifyContent: "center",
                      color: confirmId === cfg.id ? "var(--color-error-text)" : "var(--color-text-dim)",
                      cursor: "pointer",
                      opacity: confirmId === cfg.id ? 1 : 0,
                      transition: "opacity 0.1s, color 0.1s", fontSize: "12px",
                    }}
                  >
                    ×
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
