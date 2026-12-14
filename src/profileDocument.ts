import type { SubscriptionEndpointInfo } from "./types.ts";

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
export type ProfileDocument = { version: 1; profile: { [key: string]: JsonValue } };
export type DocumentIssue = {
  path: string;
  message: string;
  severity: "error" | "warning";
  proxyExit?: { exit: string; node: string };
};
export type DocumentNode = { id: string; path: string; kind: string; label: string; detail: string; editable: boolean; column: number; order: number };
export type DocumentEdge = { id: string; from: string; to: string; path: string; label: string };
export type DocumentGraph = { nodes: DocumentNode[]; edges: DocumentEdge[]; issues: DocumentIssue[] };

const isObject = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const isJson = (value: unknown): value is JsonValue => {
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(isJson);
  return isObject(value) && Object.values(value).every(isJson);
};
const escape = (part: string): string => part.replace(/~/g, "~0").replace(/\//g, "~1");
const parts = (path: string): string[] => {
  if (path === "") return [];
  if (!path.startsWith("/")) throw new Error("Path must be a JSON pointer");
  return path.slice(1).split("/").map((part) => {
    if (/~(?![01])/.test(part)) throw new Error("Malformed JSON pointer");
    return part.replace(/~1/g, "/").replace(/~0/g, "~");
  });
};

export function parseProfileDocument(text: string): { document: ProfileDocument | null; issues: DocumentIssue[] } {
  let parsed: unknown;
  try { parsed = JSON.parse(text); }
  catch { return { document: null, issues: [{ path: "", message: "Invalid JSON", severity: "error" }] }; }
  if (!isObject(parsed) || parsed.version !== 1 || !isObject(parsed.profile) || !isJson(parsed.profile)) {
    return { document: null, issues: [{ path: "", message: "Expected a version 1 profile document", severity: "error" }] };
  }
  return { document: parsed as ProfileDocument, issues: [] };
}

export function buildProfileGraph(document: ProfileDocument, endpoints: SubscriptionEndpointInfo[]): DocumentGraph {
  return analyzeProfileDocument(document, endpoints, true);
}

export function validateEndpointReferences(document: ProfileDocument, endpoints: SubscriptionEndpointInfo[], saved: ProfileDocument): DocumentIssue[] {
  return analyzeProfileDocument(document, endpoints, false, saved).issues;
}

function analyzeProfileDocument(document: ProfileDocument, endpoints: SubscriptionEndpointInfo[], collectGraph: boolean, saved?: ProfileDocument): DocumentGraph {
  const nodes: DocumentNode[] = [];
  const edges: DocumentEdge[] = [];
  const issues: DocumentIssue[] = [];
  const matches = new Map<string, { endpoint: SubscriptionEndpointInfo; id: string }[]>();
  const add = (path: string, kind: string, label: string, editable: boolean, column: number, order = 0, detail = "") => {
    if (!collectGraph) return;
    nodes.push({ id: path, path, kind, label: safeLabel(label), detail, editable, column, order });
  };
  const edge = (from: string, to: string, path: string, label: string) => {
    if (collectGraph) edges.push({ id: `${from}:${path}->${to}`, from, to, path, label });
  };
  const reference = (from: string, key: unknown, path: string, label: string, exit?: { name: string; retained: boolean }) => {
    const candidates = typeof key === "string" ? matches.get(key) ?? [] : [];
    const match = candidates.length === 1 ? candidates[0] : undefined;
    if (exit && candidates.length < 2 && (!match || match.endpoint.isMissing)) {
      const node = match?.endpoint.name || (typeof key === "string" && /^[0-9a-f]{16}$/u.test(key) ? key : "");
      issues.push({
        path,
        message: !node ? "Endpoint reference is missing" : exit.retained
          ? "Node {node} is no longer in the subscription for proxy exit {exit}."
          : "Node {node} is unavailable for proxy exit {exit}.",
        severity: exit.retained ? "warning" : "error",
        ...(node ? { proxyExit: { node: safeLabel(node), exit: safeLabel(exit.name) } } : {}),
      });
    } else if (!match) {
      issues.push({ path, message: candidates.length > 1 ? "Endpoint reference is ambiguous" : "Endpoint reference is missing", severity: "error" });
    } else if (match.endpoint.isMissing) {
      issues.push({ path, message: "The saved server is unavailable. Its explicit rules remain blocked.", severity: "warning" });
    }
    if (!match) {
      if (!collectGraph) return;
      const id = `/unresolved${path}`;
      add(id, "endpoint", "Unresolved endpoint", false, 3);
      edge(from, id, path, label);
    } else {
      edge(from, match.id, path, label);
    }
  };
  endpoints.forEach((endpoint, index) => {
    const id = collectGraph ? `/endpoints/${encodeURIComponent(endpoint.key)}:${index}` : "";
    add(id, "endpoint", endpoint.name, false, 3, index, endpoint.protocol ?? "Endpoint");
    matches.set(endpoint.key, [...(matches.get(endpoint.key) ?? []), { endpoint, id }]);
  });
  add("/profile", "setting", "Profile settings", true, 0);
  const target = (name: string) => {
    const id = `/targets/${name}`;
    if (!nodes.some((node) => node.id === id)) add(id, "target", name, false, 3);
    return id;
  };
  const opaque = (value: JsonValue, path: string, label: string) => {
    add(path, "opaque", /password|secret|token|url|key|credential|path/i.test(label) ? "Protected setting" : label, false, 0, 0, "Unsupported settings (read-only)");
    if (isObject(value)) for (const [key, child] of Object.entries(value)) opaque(child as JsonValue, `${path}/${escape(key)}`, key);
    else if (Array.isArray(value)) value.forEach((child, index) => { if (isObject(child)) opaque(child, `${path}/${index}`, String(index + 1)); });
  };
  const routing = (value: JsonValue, path: string, label: string, kind = "selector", editable = true) => {
    if (Array.isArray(value) && value.length === 0) return;
    if (!Array.isArray(value)) { add(path, kind, label, editable, 1); return; }
    value.forEach((entry, index) => {
      const item = `${path}/${index}`;
      if (collectGraph) {
        const selectors = isObject(entry) ? entry.selectors : null;
        const summary = Array.isArray(selectors)
          ? selectors.filter((selector): selector is string => typeof selector === "string").slice(0, 2).map(safeLabel).join(", ")
          : isObject(entry) && typeof entry.destination === "string" ? safeLabel(entry.destination) : "";
        const remaining = Array.isArray(selectors) ? Math.max(0, selectors.length - 2) : 0;
        add(item, kind, label, editable && isObject(entry), 1, index, summary + (remaining ? ` +${remaining}` : ""));
      }
      if (!isObject(entry)) return;
      const output = isObject(entry.target) ? entry.target : entry;
      if (collectGraph && (output.kind === "proxy" || output.kind === "direct" || output.kind === "block")) edge(item, target(output.kind), `${item}/target`, output.kind);
      if (output.kind === "node") reference(item, output.endpointKey, `${item}/target/endpointKey`, "endpoint");
      if (collectGraph && output.kind === "interface" && typeof output.interfaceName === "string") {
        const targetId = `/interfaces/${encodeURIComponent(output.interfaceName)}`;
        if (!nodes.some((node) => node.id === targetId)) add(targetId, "interface", output.interfaceName, false, 3);
        edge(item, targetId, `${item}/target/interfaceName`, "interface");
      }
    });
  };
  const routingValue = document.profile.routing;
  if (isObject(routingValue)) {
    if (Array.isArray(routingValue.user)) routing(routingValue.user as JsonValue, "/profile/routing/user", "User rule");
    if (Array.isArray(routingValue.base)) routing(routingValue.base as JsonValue, "/profile/routing/base", "Base rule");
  }
  const settings: Record<string, true> = { name: true, interfaceName: true, autoConnect: true, privateLanDirect: true, xraySocksPort: true, xrayHttpPort: true, useSystemProxy: true, proxyBypass: true, xrayMode: true, xrayTunInterface: true, xrayTunIp: true, xrayTunMtu: true, waitForInterface: true, endpointBypasses: true, xrayDomainStrategy: true, xrayDomainMatcher: true, xrayDirectDomainStrategy: true, xraySplitDefault: true, xrayQuicReject: true, xraySockopts: true, xrayConnectionIdleSecs: true, xrayTunDnsServers: true, tunnelRole: true, tunnelNetworks: true, tunnelDnsDomains: true };
  for (const [key, value] of Object.entries(document.profile)) {
    const path = `/profile/${escape(key)}`;
    if (!collectGraph && key !== "subscription" && key !== "xrayDns" && key !== "xrayProxyExits" && key !== "routes" && key !== "xrayServiceChecks") continue;
    if (value === null || key === "routing") continue;
    if (key === "mihomo" && isObject(value)) {
      add(path, "setting", "Mihomo", true, 0);
      if (typeof value.entryGroup === "string" && value.entryGroup) {
        add(`${path}/entryGroup`, "reference", value.entryGroup, true, 1);
      }
      if (isObject(value.groupSelections)) {
        for (const [group, member] of Object.entries(value.groupSelections)) {
          if (typeof member !== "string") continue;
          const item = `${path}/groupSelections/${escape(group)}`;
          add(item, "reference", group, true, 1);
          const destination = `/mihomo-members/${encodeURIComponent(group)}`;
          add(destination, "target", member, false, 3);
          edge(item, destination, item, "selection");
        }
      }
    } else if (key === "subscription" && document.profile.backend === "mihomo") {
      add(path, "source", "Subscription", false, 0);
    } else if (key === "subscription" && isObject(value)) {
      add(path, "source", "Subscription", false, 0);
      add(`${path}/activeKey`, "reference", "Primary endpoint", true, 1);
      const primary = value.activeKey ?? endpoints.find((endpoint) => endpoint.active)?.key;
      reference(`${path}/activeKey`, primary, `${path}/activeKey`, "primary");
      for (const category of ["backupKeys", "poolKeys"]) {
        const entries = value[category];
        const listPath = `${path}/${category}`;
        if (Array.isArray(entries) && entries.length === 0 || entries == null) continue;
        add(listPath, "pool", category === "backupKeys" ? "Ordered backups" : "Verified pool members", category === "backupKeys", 1);
        if (Array.isArray(entries)) entries.forEach((entry, index) => {
          const item = `${listPath}/${index}`;
          add(item, "reference", category === "backupKeys" ? "Backup endpoint" : "Pool member", category === "backupKeys", 1, index, String(index + 1));
          if (isObject(entry)) reference(item, entry.key, `${item}/key`, category);
        });
      }
      const pool = value.nodePool;
      if (pool != null && (!isObject(pool) || Object.entries(pool).some(([key, item]) =>
        key === "filters" ? !Array.isArray(item) || item.length > 0 : key === "verifyExitCountry" ? item !== false : true))) {
        add(`${path}/nodePool`, "pool", "Endpoint pool", true, 1);
        if (isObject(pool) && Array.isArray(pool.filters)) pool.filters.forEach((filter, index) => add(`${path}/nodePool/filters/${index}`, "pool", "Pool filter", isObject(filter), 1, index));
      }
      for (const field of ["autoReturnPrimary", "refreshIntervalMinutes"]) if (value[field] != null) add(`${path}/${field}`, "setting", field, true, 0);
    } else if (key === "routes") routing(value, path, "Policy route", "routing");
    else if (key === "xrayServiceChecks") routing(value, path, "Service check", "selector");
    else if (key === "xrayDns" && isObject(value)) {
      const configured = Object.entries(value).some(([field, item]) => {
        if (field === "servers") return !Array.isArray(item) || item.length > 0;
        if (field === "hosts") return !isObject(item) || Object.keys(item).length > 0;
        if (field === "fakeDns") return item !== false;
        if (["queryStrategy", "enableParallelQuery", "outboundKey", "outbound"].includes(field)) return item != null;
        return true;
      });
      if (!configured) continue;
      add(path, "dns", "DNS", true, 1);
      if (value.outboundKey !== undefined && value.outboundKey !== null) reference(path, value.outboundKey, `${path}/outboundKey`, "DNS outbound");
      if (collectGraph && Array.isArray(value.servers)) value.servers.forEach((server, index) => {
        const item = `${path}/servers/${index}`;
        add(item, "dns", "DNS server", isObject(server), 1, index);
        if (isObject(server) && (server.route === "proxy" || server.route === "direct")) edge(item, target(server.route), `${item}/route`, server.route);
      });
    } else if (key === "xrayProxyExits" && Array.isArray(value)) {
      if (value.length === 0) continue;
      add(path, "exit", "Named exits", true, 1);
      const previous = saved?.profile.xrayProxyExits;
      value.forEach((entry, index) => {
        const item = `${path}/${index}`;
        const name = isObject(entry) && typeof entry.name === "string" ? entry.name : "Named exit";
        add(item, "exit", name, isObject(entry), 1, index);
        if (!isObject(entry) || !isObject(entry.target)) return;
        const output = entry.target;
        const prior = Array.isArray(previous) ? previous.find((entry) =>
          isObject(entry) && entry.name === name && isObject(entry.target) && entry.target.kind === output.kind
        ) : undefined;
        const oldTarget = isObject(prior) && isObject(prior.target) ? prior.target : null;
        add(`${item}/target`, "target", "Connection target", true, 1, index);
        if (output.kind === "node") reference(item, output.endpointKey, `${item}/target/endpointKey`, "exit endpoint",
          { name, retained: oldTarget !== null && oldTarget.endpointKey === output.endpointKey });
        else if (output.kind === "pool" && Array.isArray(output.endpointKeys)) output.endpointKeys.forEach((ref, member) =>
          reference(item, ref, `${item}/target/endpointKeys/${member}`, "pool member",
            { name, retained: Array.isArray(oldTarget?.endpointKeys) && oldTarget.endpointKeys.includes(ref) }));
        else if (collectGraph && (output.kind === "direct" || output.kind === "rules")) edge(item, target(output.kind === "direct" ? "direct" : "proxy"), `${item}/target/kind`, "exit");
      });
    } else if (settings[key] === true || key === "id" || key === "backend") continue;
    else if (key === "configPath") add(path, "source", "Managed source", false, 0);
    else if (!Array.isArray(value) || value.length > 0) {
      if (!isObject(value) || Object.keys(value).length > 0) opaque(value, path, key);
    }
  }
  if (!collectGraph) return { nodes, edges, issues };
  const referencedEndpoints = new Set(edges.map((connection) => connection.to));
  return { nodes: nodes.filter((node) => node.kind !== "endpoint" || referencedEndpoints.has(node.id)), edges, issues };
}
function safeLabel(value: string): string {
  return value.replace(/\b[a-z][a-z0-9+.-]*:\/\/\S+/gi, "[link]").replace(/[0-9a-f]{8}-[0-9a-f-]{27,}/gi, "[id]").replace(/[\r\n\t]/g, " ").slice(0, 100);
}

function patch(document: ProfileDocument, path: string, value: JsonValue | undefined): ProfileDocument {
  const keys = parts(path);
  if (keys.length < 2 || keys[0] !== "profile") throw new Error("Document paths must address the profile");
  const root = structuredClone(document);
  let current: unknown = root;
  for (const key of keys.slice(0, -1)) {
    if (current === null || typeof current !== "object" || !Object.prototype.hasOwnProperty.call(current, key)) throw new Error("Path does not exist");
    current = (current as Record<string, unknown>)[key];
  }
  const last = keys[keys.length - 1]!;
  if (Array.isArray(current)) {
    if (!/^(0|[1-9]\d*)$/.test(last)) throw new Error("Invalid array index");
    const index = Number(last);
    if (!Number.isSafeInteger(index) || index >= current.length) throw new Error("Path does not exist");
    if (value === undefined) current.splice(index, 1); else current[index] = value;
  } else if (isObject(current)) {
    if (value === undefined) {
      if (!Object.prototype.hasOwnProperty.call(current, last)) throw new Error("Path does not exist");
      delete current[last];
    } else Object.defineProperty(current, last, { value, enumerable: true, configurable: true, writable: true });
  } else throw new Error("Path does not exist");
  return root;
}
export function setDocumentValue(document: ProfileDocument, path: string, value: JsonValue): ProfileDocument { return patch(document, path, value); }
export function removeDocumentValue(document: ProfileDocument, path: string): ProfileDocument { return patch(document, path, undefined); }
export function moveRoutingRule(document: ProfileDocument, layer: "base" | "user", index: number, offset: number): ProfileDocument {
  const routing = document.profile.routing;
  if (!isObject(routing) || !Array.isArray(routing[layer])) return document;
  const rows = [...routing[layer]];
  const destination = index + offset;
  if (index < 0 || index >= rows.length || destination < 0 || destination >= rows.length) return document;
  const [row] = rows.splice(index, 1);
  rows.splice(destination, 0, row!);
  return setDocumentValue(document, `/profile/routing/${layer}`, rows);
}
export function changeRoutingRuleLayer(document: ProfileDocument, layer: "base" | "user", index: number, destination: "base" | "user"): ProfileDocument {
  const routing = document.profile.routing;
  if (!isObject(routing) || !Array.isArray(routing[layer]) || layer === destination) return document;
  const source = [...routing[layer]];
  const [row] = source.splice(index, 1);
  if (row === undefined) return document;
  const targetRows = Array.isArray(routing[destination]) ? [...routing[destination]] : [];
  targetRows.push(row);
  let next = setDocumentValue(document, `/profile/routing/${destination}`, targetRows);
  next = setDocumentValue(next, `/profile/routing/${layer}`, source);
  return next;
}
export function connectDocumentNode(document: ProfileDocument, path: string, target: string): ProfileDocument {
  const keys = parts(path);
  const node = getAt(document, keys);
  const endpointKey = target.startsWith("node:") ? target.slice(5) : null;
  const unsupported = () => new Error("Unsupported connection target");
  if (endpointKey !== null && !endpointKey) throw new Error("Endpoint reference is missing");
  if (/^\/profile\/routing\/(base|user)\/\d+$/.test(path) && isObject(node)) {
    const output: Record<string, JsonValue> | null = target.startsWith("node:") ? { kind: "node", endpointKey: target.slice(5) }
      : target.startsWith("interface:") ? {
        ...(isObject(node.target) && node.target.kind === "interface" ? node.target : {}),
        kind: "interface", interfaceName: target.slice(10),
      }
      : ["proxy", "direct", "block"].includes(target) ? { kind: target } : null;
    if (!output) throw unsupported();
    return setDocumentValue(document, `${path}/target`, output);
  }
  if (path === "/profile/subscription/activeKey") {
    if (endpointKey === null) throw unsupported();
    return setDocumentValue(document, path, endpointKey);
  }
  if (/^\/profile\/subscription\/backupKeys\/\d+$/.test(path) && isObject(node)) {
    if (endpointKey === null) throw unsupported();
    return setDocumentValue(document, `${path}/key`, endpointKey);
  }
  if (/^\/profile\/xrayServiceChecks\/\d+$/.test(path) && isObject(node)) {
    if (endpointKey === null) throw unsupported();
    return setDocumentValue(document, `${path}/endpointKey`, endpointKey);
  }
  if (path === "/profile/xrayDns" && isObject(node)) {
    if (endpointKey === null) throw unsupported();
    return setDocumentValue(document, `${path}/outboundKey`, endpointKey);
  }
  if (/^\/profile\/xrayDns\/servers\/\d+$/.test(path) && isObject(node)) {
    if (!["proxy", "direct", "none"].includes(target)) throw unsupported();
    return setDocumentValue(document, `${path}/route`, target);
  }
  if (/^\/profile\/xrayProxyExits\/\d+\/target$/.test(path) && isObject(node)) {
    if (endpointKey !== null && node.kind === "pool" && Array.isArray(node.endpointKeys)) {
      return setDocumentValue(document, `${path}/endpointKeys`, node.endpointKeys.includes(endpointKey) ? node.endpointKeys : [...node.endpointKeys, endpointKey]);
    }
    const { endpointKey: _oldKey, endpointKeys: _oldKeys, ...rest } = node;
    if (endpointKey !== null) return setDocumentValue(document, path, { ...rest, kind: "node", endpointKey } as JsonValue);
    if (target !== "proxy" && target !== "direct") throw unsupported();
    return setDocumentValue(document, path, { ...rest, kind: target === "proxy" ? "rules" : "direct" } as JsonValue);
  }
  throw unsupported();
}
function getAt(document: ProfileDocument, keys: string[]): unknown {
  let current: unknown = document;
  for (const key of keys) {
    if (current === null || typeof current !== "object") return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}
export function documentDiff(before: ProfileDocument, after: ProfileDocument): string[] {
  const changed = new Set<string>();
  const compare = (a: unknown, b: unknown, path: string) => {
    if (Object.is(a, b)) return;
    if (Array.isArray(a) && Array.isArray(b)) { for (let i = 0; i < Math.max(a.length, b.length); i++) compare(a[i], b[i], `${path}/${i}`); return; }
    if (isObject(a) && isObject(b)) { for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) compare(a[key], b[key], `${path}/${escape(key)}`); return; }
    changed.add(path || "");
  };
  compare(before, after, "");
  return [...changed].sort();
}

function equalJson(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((value, i) => equalJson(value, b[i]));
  return isObject(a) && isObject(b) && Object.keys(a).length === Object.keys(b).length &&
    Object.keys(a).every((key) => Object.prototype.hasOwnProperty.call(b, key) && equalJson(a[key], b[key]));
}

function hasVaultReference(value: unknown): boolean {
  if (typeof value === "string") return value.startsWith("vault:");
  if (Array.isArray(value)) return value.some(hasVaultReference);
  return isObject(value) && Object.values(value).some(hasVaultReference);
}

export function rebaseSubscriptionDraft(
  before: ProfileDocument, draft: ProfileDocument, saved: ProfileDocument, endpoints: SubscriptionEndpointInfo[],
): ProfileDocument | null {
  if (saved.profile.backend !== "xray" || saved.profile.id !== before.profile.id ||
      !isObject(saved.profile.subscription)) return null;

  const availability = new Map(endpoints.map((endpoint) => [endpoint.key, endpoint.isMissing]));
  // Availability comes from the fresh catalog; the pinned key is still a user choice.
  const reconcile = (document: ProfileDocument) => {
    const routing = document.profile.routing;
    if (!isObject(routing)) return document.profile;
    return { ...document.profile, routing: Object.fromEntries(Object.entries(routing).map(([layer, rules]) => [
      layer, (layer === "user" || layer === "base") && Array.isArray(rules) ? rules.map((rule) => {
        if (!isObject(rule) || !isObject(rule.target) || rule.target.kind !== "node" ||
            typeof rule.target.endpointKey !== "string") return rule;
        const missing = availability.get(rule.target.endpointKey);
        if (missing === undefined) return rule;
        return rule.target.missing === missing ? rule : { ...rule, target: { ...rule.target, missing } };
      }) : rules,
    ])) };
  };
  let conflict = false;
  const field = (object: Record<string, unknown>, key: string) =>
    Object.prototype.hasOwnProperty.call(object, key) ? object[key] : undefined;
  const merge = (old: unknown, edit: unknown, current: unknown, section: string): unknown => {
    if (equalJson(edit, old) || equalJson(edit, current)) return current;
    if (["", "/routing", "/subscription"].includes(section) && isObject(old) && isObject(edit) && isObject(current)) {
      return Object.fromEntries([...new Set([...Object.keys(current), ...Object.keys(edit), ...Object.keys(old)])]
        .map((key) => [key, merge(field(old, key), field(edit, key), field(current, key), `${section}/${key}`)])
        .filter(([, value]) => value !== undefined));
    }
    // Ordered lists have no stable row IDs, and vault tokens identify paths, not values.
    if (equalJson(current, old) && !hasVaultReference(old) && !hasVaultReference(edit)) return edit;
    conflict = true;
    return current;
  };
  const profile = merge(reconcile(before), reconcile(draft), reconcile(saved), "") as ProfileDocument["profile"];
  return conflict ? null : { ...draft, profile };
}
