import { useState } from "react";
import { useT } from "../i18n";
import { defaultPrefix, interfaceRoutes } from "../routeOverview";
import type { DnsLinkStatus, NetIntentView, RouteEntry, SystemRoute } from "../types";
import Skeleton from "./ui/Skeleton";
import "./RouteOverview.css";

export function RoutePrefixes({ values, defaults = false }: { values: readonly string[]; defaults?: boolean }) {
  const t = useT();
  const display = (value: string) => defaults && defaultPrefix(value)
    ? <span key={value}>{t(value === "::/0" ? "routes.defaultIpv6" : "routes.defaultIpv4")}</span>
    : <code key={value}>{value}</code>;
  return <div className="route-overview-prefixes">
    {values.slice(0, 3).map(display)}
    {values.length > 3 && <details>
      <summary>{t("routes.moreDestinations", { n: values.length - 3 })}</summary>
      <div className="route-overview-prefixes">{values.slice(3).map(display)}</div>
    </details>}
  </div>;
}

export function overviewLinkName(name: string, names: ReadonlyMap<string, string>) {
  return names.get(name) ?? (name === "tun-happ" || name === "happ-xray" ? "Happ" : name);
}

export function InterfaceRoutes({ routes, dns, names, intents, hideIpv6, loading, error, onRefresh }: {
  routes: readonly (SystemRoute | RouteEntry)[] | null;
  dns: readonly DnsLinkStatus[];
  names: ReadonlyMap<string, string>;
  intents: readonly NetIntentView[];
  hideIpv6: boolean;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}) {
  const t = useT();
  const [hideDefaults, setHideDefaults] = useState(false);
  const groups = interfaceRoutes(routes ?? [], intents, { hideIpv6, hideDefaults });
  const domains = new Map(dns.filter((link) => link.servers.length).map((link) => [
    link.interfaceName,
    [...new Set(link.domains.map(({ domain }) => domain).filter((domain) => domain && domain !== "."))],
  ]));
  for (const [link, suffixes] of domains) if (suffixes.length && !groups.has(link)) groups.set(link, []);
  const bridges = [];
  const links = [];
  for (const [name, prefixes] of groups) {
    const label = overviewLinkName(name, names);
    const suffixes = domains.get(name);
    const row = <li className="route-overview-row" key={name}>
      <div className="route-overview-label"><strong>{label}</strong>{label !== name && <code>{name}</code>}</div>
      <div className="route-overview-detail">
        {prefixes.length > 0 && <RoutePrefixes values={prefixes} defaults />}
        {!!suffixes?.length && <div className="route-overview-domains">
          <span>{t("routes.dnsDomains")}</span><RoutePrefixes values={suffixes} />
        </div>}
      </div>
    </li>;
    if (/^(docker0|br-[0-9a-f]{12})$/.test(name) && label === name && !prefixes.some(defaultPrefix) && !suffixes?.length) {
      bridges.push(row);
    } else links.push(row);
  }
  return <section className="route-overview-section" aria-labelledby="interface-routes-heading" aria-busy={loading}>
    <div className="system-head-row route-overview-heading">
      <h3 id="interface-routes-heading">{t("routes.interfaceRoutes")}</h3>
      <div className="route-overview-actions">
        <label className="route-map-toggle">
          <input type="checkbox" checked={hideDefaults} onChange={(event) => setHideDefaults(event.target.checked)} />
          {t("routes.hideDefaultRoutes")}
        </label>
        <button type="button" className="btn-sm" disabled={loading} onClick={onRefresh}>{t("common.refresh")}</button>
      </div>
    </div>
    {error && <p className="save-notice" role="alert">{t("routes.loadError", { err: error })}</p>}
    {loading && !routes && <Skeleton height="4rem" />}
    {!!groups.size && <ul className="route-overview-list">
      {links}
      {bridges.length > 0 && <li className="route-overview-bridges"><details>
        <summary>{t("routes.containerBridges", { n: bridges.length })}</summary>
        <ul className="route-overview-list">{bridges}</ul>
      </details></li>}
    </ul>}
    {!loading && !error && !groups.size && <p className="row-hint">{t(hideIpv6 || hideDefaults ? "routes.noVisibleRoutes" : "routes.none")}</p>}
  </section>;
}
