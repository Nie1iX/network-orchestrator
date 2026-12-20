import type { JsonValue, ProfileDocument } from "./profileDocument.ts";

export const SIMPLE_ROUTING_ACTIONS = ["block", "direct", "proxy"] as const;
export type SimpleRoutingAction = typeof SIMPLE_ROUTING_ACTIONS[number];

type JsonObject = { [key: string]: JsonValue };
type SimpleRow = JsonObject & { selectors: string[]; target: { kind: SimpleRoutingAction } };
const SELECTOR_ERROR = "Enter a site or network without credentials.";

function isObject(value: JsonValue | undefined): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isSimpleRow(row: JsonValue): row is SimpleRow {
  if (!isObject(row) || row.port != null || row.network != null || !Array.isArray(row.selectors) || !row.selectors.length) return false;
  const target = row.target;
  return isObject(target) && Object.keys(target).length === 1 && SIMPLE_ROUTING_ACTIONS.some((action) => action === target.kind)
    && Object.keys(row).every((key) => key === "selectors" || key === "target" || key === "port" || key === "network")
    && row.selectors.every((selector) => typeof selector === "string" && selector.trim() && !/[\r\n]/.test(selector));
}

export function normalizeRuleSelector(value: string): string {
  value = value.trim();
  if (/^(?:domain|full|keyword|regexp|geosite|geoip|ip):/i.test(value) || /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d+)?$/.test(value) || /^(?=.*:.*:)[\da-f:.]+(?:\/\d+)?$/i.test(value)) return value;
  let url: URL;
  try {
    url = new URL(value.includes("://") ? value : `https://${value}`);
  } catch {
    throw new Error(SELECTOR_ERROR);
  }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password) throw new Error(SELECTOR_ERROR);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  return host.includes(":") || /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) ? host : `domain:${host}`;
}

export function simpleRoutingLists(document: ProfileDocument): Record<SimpleRoutingAction, string> {
  const { backend, routing } = document.profile;
  if (backend !== "xray" || !isObject(routing) || !Array.isArray(routing.user)) return { block: "", direct: "", proxy: "" };
  const lists: Record<SimpleRoutingAction, string[]> = { block: [], direct: [], proxy: [] };
  for (const row of routing.user) {
    if (isSimpleRow(row)) {
      const list = lists[row.target.kind];
      for (const selector of row.selectors) list.push(selector);
    }
  }
  return { block: lists.block.join("\n"), direct: lists.direct.join("\n"), proxy: lists.proxy.join("\n") };
}

function retainSelectors(selectors: string[], wanted: Map<string, number>): string[] {
  let retained: string[] | undefined;
  for (let index = 0; index < selectors.length; index++) {
    const selector = selectors[index]!;
    const key = selector.trim();
    const count = wanted.get(key);
    if (count) {
      wanted.set(key, count - 1);
      retained?.push(selector);
    } else retained ??= selectors.slice(0, index);
  }
  return retained ?? selectors;
}

export function updateSimpleRoutingLists(
  document: ProfileDocument, edits: Partial<Record<SimpleRoutingAction, string>>,
): ProfileDocument {
  const { backend, routing } = document.profile;
  if (backend !== "xray" || (routing !== undefined && !isObject(routing))
    || SIMPLE_ROUTING_ACTIONS.every((action) => edits[action] === undefined)) return document;
  const user = routing?.user;
  if (user !== undefined && !Array.isArray(user)) return document;
  const rows = user ?? [];
  const changes: Partial<Record<SimpleRoutingAction, { wanted: Map<string, number>; existing: Set<string> }>> = {};
  for (const action of SIMPLE_ROUTING_ACTIONS) {
    const text = edits[action];
    if (text === undefined) continue;
    const wanted = new Map<string, number>();
    for (const line of text.split(/\r\n?|\n/)) {
      const selector = line.trim();
      if (selector) wanted.set(selector, (wanted.get(selector) ?? 0) + 1);
    }
    changes[action] = { wanted, existing: new Set() };
  }
  for (const row of rows) {
    if (!isSimpleRow(row)) continue;
    const existing = changes[row.target.kind]?.existing;
    if (existing) for (const selector of row.selectors) existing.add(selector.trim());
  }

  const appended: JsonValue[] = [];
  for (const action of SIMPLE_ROUTING_ACTIONS) {
    const change = changes[action];
    if (!change) continue;
    const { wanted, existing } = change;
    const additions = new Set<string>();
    for (const [selector, count] of wanted) {
      // Preserve exact existing strings; only new text is normalized.
      if (existing.has(selector)) continue;
      const normalized = selector.startsWith("#") ? selector : normalizeRuleSelector(selector);
      if (existing.has(normalized)) wanted.set(normalized, (wanted.get(normalized) ?? 0) + count);
      else additions.add(normalized);
    }
    if (additions.size) appended.push({ selectors: [...additions], target: { kind: action } });
  }

  // Consume retained occurrences in the order Xray evaluates them, not in textarea order.
  let updated: JsonValue[] | undefined;
  for (let index = 0; index < rows.length; index++) {
    const row = rows[index]!;
    if (isSimpleRow(row)) {
      const wanted = changes[row.target.kind]?.wanted;
      if (wanted) {
        const selectors = retainSelectors(row.selectors, wanted);
        if (selectors !== row.selectors) {
          updated ??= rows.slice(0, index);
          if (selectors.length) updated.push({ ...row, selectors });
          continue;
        }
      }
    }
    updated?.push(row);
  }
  if (!updated) {
    if (!appended.length) return document;
    updated = rows.concat(appended);
  } else updated.push(...appended);
  return { ...document, profile: { ...document.profile, routing: { ...(routing ?? { base: [] }), user: updated } } };
}
