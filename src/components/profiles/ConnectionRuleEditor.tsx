import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { tr } from "../../i18n";
import { ChevronIcon, GripVerticalIcon } from "../../icons";
import type { NetworkInterface, RouteCheckResult, RoutingLayer, SubscriptionEndpointInfo } from "../../types";
import { type JsonValue, type ProfileDocument, changeRoutingRuleLayer, connectDocumentNode, moveRoutingRule, removeDocumentValue, setDocumentValue } from "../../profileDocument";
import "./ConnectionRuleEditor.css";

interface Props {
  document: ProfileDocument;
  endpoints: SubscriptionEndpointInfo[];
  interfaces: NetworkInterface[];
  selectedPath: string | null;
  onSelect: (path: string) => void;
  onChange: (document: ProfileDocument) => void;
  disabled?: boolean;
  explanation?: RouteCheckResult | null;
}
type Rule = { path: string; key: "routing" | "routes"; index: number; layer?: RoutingLayer; value: Record<string, JsonValue> };
type Exit = { id: string; label: string; unavailable?: boolean };
const RULE_LAYERS = ["user", "base"] as const;

function getRules(document: ProfileDocument, layer?: RoutingLayer): Rule[] {
  const routing = document.profile.routing;
  const values = layer
    ? routing !== null && typeof routing === "object" && !Array.isArray(routing) ? routing[layer] : undefined
    : document.profile.routes;
  return Array.isArray(values) ? values.flatMap((value, index) =>
    value !== null && typeof value === "object" && !Array.isArray(value)
      ? [{ path: layer ? `/profile/routing/${layer}/${index}` : `/profile/routes/${index}`, key: layer ? "routing" : "routes", layer, index, value }]
      : []
  ) : [];
}
function selectorKey(rule: Rule): string { return rule.key === "routes" ? "destination" : "selectors"; }
function selector(rule: Rule): string {
  const value = rule.value[selectorKey(rule)];
  return Array.isArray(value) ? value.join(", ") : String(value ?? rule.value.destination ?? "");
}
function outputId(rule: Rule): string {
  const target = rule.value.target;
  if (target !== null && typeof target === "object" && !Array.isArray(target)) {
    if (target.kind === "node") return `node:${target.endpointKey}`;
    if (target.kind === "interface") return `interface:${target.interfaceName}`;
    if (typeof target.kind === "string") return target.kind;
  }
  return rule.key === "routes" ? "proxy" : "";
}
function newSelectors(text: string): string[] {
  return text.split(/[\n,]/).map((value) => value.trim()).filter(Boolean).map((value) => {
    if (/^(?:domain|full|keyword|regexp|geosite|geoip|ip):/i.test(value) || /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d+)?$/.test(value) || /^(?=.*:.*:)[\da-f:.]+(?:\/\d+)?$/i.test(value)) return value;
    const url = new URL(value.includes("://") ? value : `https://${value}`);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new Error("Enter a site or network without credentials.");
    const host = url.hostname.replace(/^\[|\]$/g, "");
    return host.includes(":") || /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) ? host : `domain:${host}`;
  });
}
function remainder(document: ProfileDocument): string {
  if (document.profile.backend === "mihomo") return tr("Defined by the native Mihomo configuration");
  return tr("Other destinations follow system routing");
}

function SystemRoutes({ rules, connectionName, selectedPath, onSelect }: Pick<Props, "selectedPath" | "onSelect"> & {
  rules: Rule[];
  connectionName: string;
}) {
  if (!rules.length) return <p>{tr("No rules")}</p>;
  return <section className="connection-rule-list-section">
    <table aria-label={tr("Policy routes")}>
      <thead><tr><th scope="col">{tr("IP network")}</th><th scope="col">{tr("Connection")}</th><th scope="col" className="num">{tr("Metric")}</th></tr></thead>
      <tbody>{rules.map((rule) => <tr key={rule.path} className={selectedPath === rule.path ? "selected" : undefined}>
        <td><button type="button" className="btn-ghost btn-sm" aria-pressed={selectedPath === rule.path} onClick={() => onSelect(rule.path)}>{selector(rule) || tr("Empty condition")}</button></td>
        <td>{connectionName}</td>
        <td className="num">{Number(rule.value.metric ?? 0)}</td>
      </tr>)}</tbody>
    </table>
  </section>;
}

export default function ConnectionRuleEditor({ document, endpoints, interfaces, selectedPath, onSelect, onChange, disabled = false, explanation }: Props) {
  const xray = document.profile.backend === "xray";
  const policy = useMemo(() => ({ user: getRules(document, "user"), base: getRules(document, "base") }), [document]);
  const routes = useMemo(() => getRules(document), [document]);
  const mihomo = document.profile.backend === "mihomo";
  const selected = policy.user.find((rule) => rule.path === selectedPath)
    ?? policy.base.find((rule) => rule.path === selectedPath)
    ?? routes.find((rule) => rule.path === selectedPath);
  const [dragged, setDragged] = useState<Rule | null>(null);
  const [dropPath, setDropPath] = useState<string | null>(null);
  const expandedToggle = useRef<HTMLButtonElement>(null);
  const restoreFocus = useRef(false);
  useLayoutEffect(() => {
    if (restoreFocus.current) expandedToggle.current?.focus();
    restoreFocus.current = false;
  }, [selectedPath]);
  const [adding, setAdding] = useState(false);
  const [draftSelector, setDraftSelector] = useState("");
  const [draftExit, setDraftExit] = useState("proxy");
  const [notice, setNotice] = useState<string | null>(null);
  const [selectorDraft, setSelectorDraft] = useState<{ path: string; text: string; encoded: string } | null>(null);
  const connectionName = typeof document.profile.name === "string" ? document.profile.name : tr("This connection");
  const dnsValue = document.profile.xrayDns;
  const dns = dnsValue !== null && typeof dnsValue === "object" && !Array.isArray(dnsValue) ? dnsValue : null;
  const selectedList = selected?.layer ? policy[selected.layer] : [];
  const selectedPosition = selectedList.findIndex((rule) => rule.path === selectedPath);
  const matchedPath = explanation?.certainty === "certain" && explanation.source === "policy" ? explanation.policyPath : null;
  const matchedDefault = explanation?.certainty === "certain" && explanation.source === "default";
  const exits: Exit[] = [
    { id: "proxy", label: connectionName },
    ...(xray ? [{ id: "direct", label: tr("Direct internet") }, { id: "block", label: tr("Block") },
      ...interfaces.map((iface) => ({ id: `interface:${iface.name}`, label: iface.friendlyName || iface.name })),
      ...endpoints.map((endpoint) => ({ id: `node:${endpoint.key}`, label: endpoint.name, unavailable: endpoint.isMissing }))] : []),
  ];
  for (const layer of RULE_LAYERS) {
    for (const rule of policy[layer]) {
      const id = outputId(rule);
      if (!id || exits.some((exit) => exit.id === id)) continue;
      exits.push({ id, label: id.startsWith("interface:") ? id.slice(10) : tr("Unavailable output"), unavailable: !id.startsWith("interface:") });
    }
  }
  const exitLabels = new Map(exits.map((exit) => [exit.id, exit]));
  const outputOptions = () => <>
    <option value="block">{tr("Block")}</option>
    <option value="direct">{tr("Direct internet")}</option>
    <option value="proxy">{tr("Proxy (default server)")}</option>
    {exits.some((exit) => exit.id.startsWith("node:")) && <optgroup label={tr("Subscription servers")}>
      {exits.filter((exit) => exit.id.startsWith("node:")).map((exit) => <option key={exit.id} value={exit.id} disabled={exit.unavailable}>{exit.label}{exit.unavailable ? ` · ${tr("Unavailable output")}` : ""}</option>)}
    </optgroup>}
    {exits.some((exit) => exit.id.startsWith("interface:")) && <optgroup label={tr("Interfaces")}>
      {exits.filter((exit) => exit.id.startsWith("interface:")).map((exit) => <option key={exit.id} value={exit.id}>{exit.label}</option>)}
    </optgroup>}
    {exits.filter((exit) => exit.unavailable && !exit.id.startsWith("node:")).map((exit) => <option key={exit.id} value={exit.id} disabled>{exit.label}</option>)}
  </>;
  const updateField = (rule: Rule, key: string, value: JsonValue) => onChange(setDocumentValue(document, `${rule.path}/${key}`, value));
  const changeOutput = (rule: Rule, id: string) => {
    const exit = exitLabels.get(id);
    if (disabled || !exit || exit.unavailable) return;
    onChange(connectDocumentNode(document, rule.path, id));
  };
  const addRule = () => {
    if (disabled || mihomo) return;
    try {
      const selectors = newSelectors(draftSelector);
      const exit = exitLabels.get(draftExit);
      if (!selectors.length || !exit || exit.unavailable) return;
      if (!xray) {
        const current = document.profile.routes;
        const list = Array.isArray(current) ? current : [];
        onChange(setDocumentValue(document, "/profile/routes", [...list, ...selectors.map((destination) => ({ destination, metric: 0 }))]));
        onSelect(`/profile/routes/${list.length}`);
      } else {
        const target: Record<string, JsonValue> = draftExit.startsWith("node:") ? { kind: "node", endpointKey: draftExit.slice(5) }
          : draftExit.startsWith("interface:") ? { kind: "interface", interfaceName: draftExit.slice(10) } : { kind: draftExit };
        const routing = document.profile.routing;
        const hasRouting = routing !== null && typeof routing === "object" && !Array.isArray(routing);
        const user = hasRouting && Array.isArray(routing.user) ? routing.user : [];
        const withRouting = hasRouting ? document : setDocumentValue(document, "/profile/routing", { base: [], user: [] });
        onChange(setDocumentValue(withRouting, "/profile/routing/user", [...user, { selectors, target }]));
        onSelect(`/profile/routing/user/${user.length}`);
      }
      setAdding(false); setDraftSelector(""); setNotice(null);
    } catch { setNotice(tr("Enter a site or network without credentials.")); }
  };
  const reorder = (rule: Rule, destination: Rule, focus = false) => {
    if (disabled || !rule.layer || rule.layer !== destination.layer || rule.index === destination.index) return;
    onChange(moveRoutingRule(document, rule.layer, rule.index, destination.index - rule.index));
    setSelectorDraft(null);
    if (selectedPath === rule.path) {
      restoreFocus.current = focus;
      onSelect(destination.path);
    } else if (selected?.layer === rule.layer && selected.index >= Math.min(rule.index, destination.index) &&
        selected.index <= Math.max(rule.index, destination.index)) {
      onSelect(`/profile/routing/${rule.layer}/${selected.index + (rule.index < destination.index ? -1 : 1)}`);
    }
  };
  const endDrag = () => { setDragged(null); setDropPath(null); };
  const conditionField = (rule: Rule) => {
    const key = selectorKey(rule);
    const text = selectorDraft?.path === rule.path && selectorDraft.encoded === JSON.stringify(rule.value[key])
      ? selectorDraft.text : selector(rule);
    return <label>{tr(rule.layer ? "Condition" : "IP network")}<textarea disabled={disabled} value={text} onChange={(event) => {
      const text = event.target.value;
      const value = rule.key === "routes" ? text : text.split(/[\n,]/).map((part) => part.trim()).filter(Boolean);
      setSelectorDraft({ path: rule.path, text, encoded: JSON.stringify(value) });
      updateField(rule, key, value);
    }} /></label>;
  };
  const removeRule = (rule: Rule) => { onChange(removeDocumentValue(document, rule.path)); onSelect(""); setSelectorDraft(null); };
  const systemRoutes = <div className={`connection-rule-workspace${selected?.key === "routes" ? " with-inspector" : ""}`}>
    <SystemRoutes rules={routes} connectionName={connectionName} selectedPath={selectedPath} onSelect={onSelect} />
    {selected?.key === "routes" && <div className="connection-rule-inspector">
      {conditionField(selected)}
      <label>{tr("Metric")}<input type="number" min="0" disabled={disabled} value={Number(selected.value.metric ?? 0)} onChange={(event) => updateField(selected, "metric", Number(event.target.value))} /></label>
      <label>{tr("Gateway")}<input disabled={disabled} value={String(selected.value.via ?? "")} onChange={(event) => updateField(selected, "via", event.target.value || null)} /></label>
      <div><button type="button" className="btn-danger btn-sm" disabled={disabled} onClick={() => removeRule(selected)}>{tr("Remove rule")}</button></div>
    </div>}
  </div>;
  return <section className="connection-rule-editor">
    <header><p>{tr(xray ? "The first matching rule wins, from top to bottom." : "IP routes use kernel prefix and metric precedence.")}</p>
      {!mihomo && <button type="button" className="btn-sm" disabled={disabled} onClick={() => setAdding((value) => !value)}>{tr("Add rule")}</button>}</header>
    {mihomo && <p className="runtime-notice">{tr("Mihomo routing remains in its native configuration; Xray rules are not added here.")}</p>}
    {notice && <p className="save-notice" role="status">{notice}</p>}
    {adding && <div className="connection-rule-add">
      <label>{tr(xray ? "Site or network" : "IP network")}<textarea autoFocus disabled={disabled} value={draftSelector} onChange={(event) => setDraftSelector(event.target.value)} placeholder={xray ? tr("example.com or 10.10.0.0/16") : tr("10.10.0.0/16")}/></label>
      {xray && <label>{tr("Action")}<select disabled={disabled} value={draftExit} onChange={(event) => setDraftExit(event.target.value)}>{outputOptions()}</select></label>}
      <button type="button" className="btn-sm" disabled={disabled || !draftSelector.trim()} onClick={addRule}>{tr("Create rule")}</button>
    </div>}
    {xray && <div className="xray-rule-list">
      {!policy.user.length && !policy.base.length && <p>{tr("No rules")}</p>}
      {RULE_LAYERS.map((layer) => policy[layer].length > 0 && <section key={layer} aria-label={tr(layer === "user" ? "User layer" : "Base layer")}>
        <h3>{tr(layer === "user" ? "User layer" : "Base layer")}</h3>
        <ol>
          {policy[layer].map((rule) => {
            const expanded = rule.path === selectedPath;
            const matched = rule.path === matchedPath;
            const id = outputId(rule);
            const exit = exitLabels.get(id);
            const action = id === "block" ? tr("Block") : id === "direct" ? tr("Direct internet")
              : id.startsWith("interface:") ? tr("Interface") : id === "proxy" || id.startsWith("node:") ? tr("Proxy") : tr("Unavailable output");
            const detail = id.startsWith("node:") || id.startsWith("interface:") ? exit?.label : null;
            const conditions = [
              typeof rule.value.port === "number" ? `${tr("Port")}: ${rule.value.port}` : null,
              typeof rule.value.network === "string" ? `${tr("Network")}: ${rule.value.network}` : null,
            ].filter(Boolean).join(" · ");
            const canDrop = !disabled && dragged?.layer === layer && dragged.index !== rule.index;
            return <li key={rule.path} onDragOver={(event) => {
              if (!canDrop) { setDropPath(null); return; }
              event.preventDefault();
              event.dataTransfer.dropEffect = "move";
              setDropPath(rule.path);
            }} onDrop={(event) => {
              if (!canDrop || !dragged) return;
              event.preventDefault();
              reorder(dragged, rule);
              endDrag();
            }}>
              <div className="xray-rule-row" data-matched={matched || undefined}
                data-drop={dropPath === rule.path && dragged ? dragged.index < rule.index ? "after" : "before" : undefined}>
                {!disabled && policy[layer].length > 1 && <span className="xray-rule-grip" draggable aria-hidden="true" title={tr("profiles.dragTitle")}
                  onDragStart={(event) => {
                    event.dataTransfer.effectAllowed = "move";
                    event.dataTransfer.setData("text/plain", "");
                    setDragged(rule);
                  }} onDragEnd={endDrag}><GripVerticalIcon size={16} /></span>}
                <button ref={expanded ? expandedToggle : undefined} type="button" className="btn-ghost xray-rule-toggle"
                  aria-expanded={expanded} aria-controls={expanded ? `rule-fields-${layer}-${rule.index}` : undefined}
                  onClick={() => onSelect(expanded ? "" : rule.path)}>
                  <span className="xray-rule-position num">{rule.index + 1}</span>
                  <span className="xray-rule-condition">
                    <span>{selector(rule).replace(/(^|, )domain:/g, "$1") || tr("Empty condition")}</span>
                    {conditions && <small>{conditions}</small>}
                    {matched && <small className="xray-rule-matched">{tr("Matched")}</small>}
                  </span>
                  <span className="xray-rule-result">
                    <span data-action={id.startsWith("node:") ? "proxy" : id}>{action}</span>
                    {detail && <small>{detail}</small>}
                    {exit?.unavailable && <small className="xray-rule-unavailable">{tr("Unavailable output")}</small>}
                  </span>
                  <ChevronIcon size={14} collapsed={!expanded} />
                </button>
              </div>
              {expanded && <div id={`rule-fields-${layer}-${rule.index}`} className="connection-rule-inspector xray-rule-fields">
                {conditionField(rule)}
                <label>{tr("Action")}<select disabled={disabled} value={id} onChange={(event) => changeOutput(rule, event.target.value)}>{outputOptions()}</select></label>
                <div className="connection-rule-actions">
                  <button type="button" className="btn-sm" disabled={disabled || selectedPosition <= 0} onClick={(event) => reorder(rule, selectedList[selectedPosition - 1]!, event.detail === 0)}>{tr("Move up")}</button>
                  <button type="button" className="btn-sm" disabled={disabled || selectedPosition >= selectedList.length - 1} onClick={(event) => reorder(rule, selectedList[selectedPosition + 1]!, event.detail === 0)}>{tr("Move down")}</button>
                  <button type="button" className="btn-danger btn-sm" disabled={disabled} onClick={() => removeRule(rule)}>{tr("Remove rule")}</button>
                </div>
                <details><summary>{tr("Advanced")}</summary><label>{tr("Layer")}<select disabled={disabled} value={layer} onChange={(event) => {
                  const destination = event.target.value as RoutingLayer;
                  const next = changeRoutingRuleLayer(document, layer, rule.index, destination);
                  const rows = getRules(next, destination);
                  onChange(next);
                  onSelect(rows[rows.length - 1]?.path ?? "");
                }}><option value="user">{tr("User layer")}</option><option value="base">{tr("Base layer")}</option></select></label></details>
              </div>}
            </li>;
          })}
        </ol>
      </section>)}
      <div className="xray-rule-default" data-matched={matchedDefault || undefined}>
        <strong>{tr("All other traffic")}</strong>
        <span>{tr("Proxy (default server)")}{matchedDefault && <small className="xray-rule-matched">{tr("Matched")}</small>}</span>
      </div>
    </div>}
    {xray ? routes.length > 0 && <details className="connection-rule-dns">
      <summary>{tr("System IP routes")}</summary><p>{tr("IP routes use kernel prefix and metric precedence.")}</p>
      {systemRoutes}
    </details> : <>{systemRoutes}<p className="connection-rule-default">{tr("Default remainder")}: {remainder(document)}</p></>}
    {xray && <details className="connection-rule-dns"><summary>{tr("DNS service settings")}</summary><p>{tr("DNS is separate from packet routing. Secret values are not shown here.")}</p>
      <p>{tr("IP selectors use IPOnDemand. Required User IP checks fail closed when DNS is unavailable. Proxy overrides and explicit server rules protect application DNS through the proxy, even when resolver settings request direct.")}</p>
      <label className="connection-rule-check"><input type="checkbox" disabled={disabled} checked={dns?.fakeDns === true} onChange={(event) => {
        onChange(setDocumentValue(document, "/profile/xrayDns", { ...dns, fakeDns: event.target.checked }));
      }}/>{tr("Enable fake DNS")}</label>
      <label>{tr("DNS query strategy")}<select disabled={disabled} value={typeof dns?.queryStrategy === "string" ? dns.queryStrategy : ""} onChange={(event) => {
        onChange(setDocumentValue(document, "/profile/xrayDns", { ...dns, queryStrategy: event.target.value || null }));
      }}><option value="">{tr("Backend default")}</option><option value="useIp">{tr("Use IP")}</option><option value="useIpv4">{tr("IPv4 only")}</option><option value="useIpv6">{tr("IPv6 only")}</option></select></label>
    </details>}
  </section>;
}
