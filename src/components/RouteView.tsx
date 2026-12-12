import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import Page from "./Page";
import IntentsPanel from "./IntentsPanel";
import PanelBoundary from "./PanelBoundary";
import NetworkScheme from "./NetworkScheme";
import type { NetworkEditorState } from "../profileEditing";
import { confirm } from "@tauri-apps/plugin-dialog";
import RouteMap from "./RouteMap";
import RouteTable from "./RouteTable";
import SystemTables from "./SystemTables";
import { RouteLookupResult, RouteMap as RouteMapData } from "../types";
import { TranslationKey, tr, useT } from "../i18n";
import { setRoutesPrefs, useRoutesPrefs } from "../prefs";

type RouteTab = "overview" | "flow" | "tree" | "table" | "system";

const DIAGNOSTICS: { id: RouteTab; labelKey: TranslationKey }[] = [
  { id: "flow", labelKey: "routes.flow" },
  { id: "tree", labelKey: "routes.tree" },
  { id: "table", labelKey: "routes.table" },
  { id: "system", labelKey: "routes.system" },
];

export default function RouteView({ focusProfileId, onFocusProfile, onEditorState }: {
  focusProfileId: string | null;
  onFocusProfile: (id: string | null) => void;
  onEditorState: (state: NetworkEditorState) => void;
}) {
  const t = useT();
  const prefs = useRoutesPrefs();
  const [tab, setTab] = useState<RouteTab>(focusProfileId ? "flow" : "overview");
  const inDiagnostics = tab !== "overview";
  const showLookup = inDiagnostics && tab !== "flow";
  const [schemeState, setSchemeState] = useState<NetworkEditorState>({ dirty: false, busy: false });
  const schemeChanged = useCallback((state: NetworkEditorState) => { setSchemeState(state); onEditorState(state); }, [onEditorState]);
  useEffect(() => { if (focusProfileId) setTab("flow"); }, [focusProfileId]);
  const changeView = async (next: RouteTab) => {
    if (next === tab || schemeState.busy) return;
    if (tab === "flow" && schemeState.dirty && !await confirm(tr("Discard unsaved profile changes?"), { kind: "warning" })) return;
    setTab(next);
  };
  const [map, setMap] = useState<RouteMapData | null>(null);
  const [lookupDest, setLookupDest] = useState("");
  const [lookupResult, setLookupResult] = useState<RouteLookupResult | null>(
    null,
  );
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookupLoading, setLookupLoading] = useState(false);

  const loadSummary = useCallback(async () => {
    try {
      const data = await invoke<RouteMapData>("get_route_map", {
        includeInactive: true,
      });
      setMap(data);
    } catch {
      // summary chips are best-effort
    }
  }, []);

  useEffect(() => {
    if (!showLookup) return;
    void loadSummary();
    const handler = () => void loadSummary();
    window.addEventListener("route-changed", handler);
    return () => window.removeEventListener("route-changed", handler);
  }, [loadSummary, showLookup]);

  const lookup = async () => {
    const target = lookupDest.trim();
    if (!target) return;
    setLookupLoading(true);
    setLookupError(null);
    try {
      const data = await invoke<RouteLookupResult>("lookup_destination", {
        dest: target,
      });
      setLookupResult(data);
    } catch (err) {
      setLookupResult(null);
      setLookupError(String(err));
    } finally {
      setLookupLoading(false);
    }
  };

  const activeCount = map ? map.predicted.filter((r) => r.active).length : null;
  const conflicts = map?.diffs.length ?? null;
  const warnings = map?.warnings.length ?? null;

  return (
    <Page width="full">
      <div className="routes-toolbar">
        <h2>{t("routes.title")}</h2>
        <nav className="route-tabs" aria-label={t("routes.viewsAria")}>
          <button type="button" className={`route-tab ${!inDiagnostics ? "active" : ""}`}
            aria-pressed={!inDiagnostics} onClick={() => { void changeView("overview"); }}>
            {tr("Overview")}
          </button>
          <button type="button" className={`route-tab ${inDiagnostics ? "active" : ""}`}
            aria-pressed={inDiagnostics} onClick={() => { if (!inDiagnostics) void changeView("tree"); }}>
            {t("detail.diagnostics")}
          </button>
        </nav>
        {showLookup && map && (
          <div className="routes-summary">
            <span className="route-stat">
              {t("routes.activeCount", { n: activeCount ?? 0 })}
            </span>
            <button
              type="button"
              className={`route-stat route-stat-btn ${conflicts ? "bad" : ""}`}
              onClick={() => setTab("tree")}
              title={t("routes.conflictsTitle")}
            >
              {t("routes.conflictCount", { count: conflicts ?? 0 })}
            </button>
            <button
              type="button"
              className={`route-stat route-stat-btn ${warnings ? "warn" : ""}`}
              onClick={() => setTab("tree")}
              title={t("routes.warningsTitle")}
            >
              {t("routes.warningCount", { count: warnings ?? 0 })}
            </button>
          </div>
        )}
        {tab !== "flow" && <div className="routes-options">
          <label className="route-map-toggle">
            <input
              type="checkbox"
              checked={prefs.hideIpv6}
              onChange={(e) => setRoutesPrefs({ hideIpv6: e.target.checked })}
            />
            {t("routes.hideIpv6")}
          </label>
          {tab === "tree" && (
            <label className="route-map-toggle">
              <input
                type="checkbox"
                checked={prefs.includeStopped}
                onChange={(e) =>
                  setRoutesPrefs({ includeStopped: e.target.checked })
                }
              />
              {t("routes.includeStopped")}
            </label>
          )}
        </div>}
        {showLookup && <form
          className="lookup-input"
          title={t("routes.lookupHint")}
          onSubmit={(e) => {
            e.preventDefault();
            void lookup();
          }}
        >
          <span className="routes-lookup-label">{t("routes.lookupLabel")}</span>
          <input
            type="text"
            aria-label={t("routes.lookupLabel")}
            value={lookupDest}
            onChange={(e) => setLookupDest(e.currentTarget.value)}
            placeholder={t("routes.lookupPlaceholder")}
          />
          <button
            type="submit"
            className="btn-sm"
            disabled={lookupLoading || !lookupDest.trim()}
          >
            {lookupLoading ? "…" : t("routes.lookup")}
          </button>
        </form>}
      </div>

      {inDiagnostics && <nav className="route-tabs" aria-label={t("routes.diagnosticViews")}>
        {DIAGNOSTICS.map(({ id, labelKey }) => (
          <button key={id} type="button" className={`route-tab ${tab === id ? "active" : ""}`}
            aria-pressed={tab === id} onClick={() => { void changeView(id); }}>
            {t(labelKey)}
          </button>
        ))}
      </nav>}
      {showLookup && lookupError && <p className="error">{lookupError}</p>}
      {showLookup && lookupResult && (
        <div className="lookup-result routes-lookup-result">
          <div className="lookup-result-head">
            <span>
              {lookupResult.destination} →{" "}
              <span className="mono">
                {lookupResult.matchedRoute.destination}/
                {lookupResult.matchedRoute.prefixLen}
              </span>{" "}
              {t("routes.via")} {lookupResult.interfaceName}
              {lookupResult.table
                ? ` · ${t("routes.tableN", { n: lookupResult.table })}`
                : ""}
            </span>
            <button
              type="button"
              className="btn-ghost btn-sm"
              onClick={() => {
                setLookupResult(null);
                setLookupError(null);
              }}
            >
              {t("common.clear")}
            </button>
          </div>
          <div className="lookup-result-meta">
            {lookupResult.matchedRoute.gateway && (
              <span className="mono">
                gw {lookupResult.matchedRoute.gateway}
              </span>
            )}
            <span>
              {t("routes.metric", { n: lookupResult.matchedRoute.metric })}
            </span>
          </div>
        </div>
      )}

      <div className="route-tab-content">
        <PanelBoundary key={tab}>
          {tab === "overview" && <IntentsPanel hideIpv6={prefs.hideIpv6} />}
          {tab === "flow" && <NetworkScheme focusProfileId={focusProfileId} onFocusProfile={onFocusProfile} onEditorState={schemeChanged} />}
          {tab === "tree" && (
            <RouteMap
              hideIpv6={prefs.hideIpv6}
              includeInactive={prefs.includeStopped}
            />
          )}
          {tab === "table" && <RouteTable hideIpv6={prefs.hideIpv6} />}
          {tab === "system" && <SystemTables hideIpv6={prefs.hideIpv6} />}
        </PanelBoundary>
      </div>
    </Page>
  );
}
