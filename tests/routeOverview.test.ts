import assert from "node:assert/strict";
import test from "node:test";
import { interfaceLabels, interfaceRoutes } from "../src/routeOverview.ts";
import type { NetIntentView, RouteEntry, SystemRoute } from "../src/types.ts";

function route(destination: string, interfaceName = "wt0", extra: Partial<SystemRoute> = {}): SystemRoute {
  return {
    family: destination.includes(":") ? "ipv6" : "ipv4", destination, interfaceName,
    table: 254, routeType: "unicast", scope: "link", protocol: 79, managed: true,
    gateway: null, interfaceIndex: 2, metric: 100, prefSource: null, nexthops: [], ...extra,
  };
}

const rule: NetIntentView = {
  id: "office", destinations: ["10.10.0.0/16"], path: { kind: "interface", interface: "wt0" },
  metric: 100, enabled: true, status: "effective", detail: "", installed: 1, wanted: 1,
};

const visible = { hideIpv6: false, hideDefaults: false };

test("an installed saved rule is listed once; other paths are not consumed", () => {
  const prefix = rule.destinations[0];
  const rows = interfaceRoutes([
    route(prefix), route(prefix, "tun0", { managed: false, table: 2022 }), route("10.0.0.0/8"),
  ], [rule], visible);
  assert.deepEqual([...rows], [["tun0", [prefix]], ["wt0", ["10.0.0.0/8"]]]);
});

test("an ambiguous, foreign or disabled match stays in the interface inventory", () => {
  const prefix = rule.destinations[0];
  for (const [routes, intent] of [
    [[route(prefix), route(prefix, "tun0")], rule],
    [[route(prefix, "wt0", { managed: false })], rule],
    [[route(prefix)], { ...rule, enabled: false }],
    [[route(prefix)], { ...rule, status: "missing", installed: 0 }],
  ] as const satisfies readonly [readonly SystemRoute[], NetIntentView][]) {
    assert.deepEqual(interfaceRoutes(routes, [intent], visible).get("wt0"), [prefix]);
  }
});

test("overview keeps multipath interfaces, deduplicates prefixes per link and filters by family", () => {
  const routes = [
    route("10.0.0.0/8", "ignored", { nexthops: [
      { interfaceName: "wt0", interfaceIndex: 2, gateway: null, weight: 1 },
      { interfaceName: "tun0", interfaceIndex: 3, gateway: null, weight: 1 },
    ] }),
    route("10.0.0.0/8", "wt0", { table: 7120 }),
    route("fd00::/8"), route("0.0.0.0/0"), route("127.0.0.1/32", "lo", { routeType: "local" }),
  ];
  assert.deepEqual([...interfaceRoutes(routes, [], { hideIpv6: true, hideDefaults: true })], [
    ["tun0", ["10.0.0.0/8"]], ["wt0", ["10.0.0.0/8"]],
  ]);
  assert.deepEqual(interfaceRoutes(routes, [], visible).get("wt0"), ["0.0.0.0/0", "10.0.0.0/8", "fd00::/8"]);
});

test("basic route fallback keeps interface routes without claiming ownership", () => {
  const fallback: RouteEntry = {
    destination: "0.0.0.0", prefixLen: 0, gateway: null, interfaceIndex: 5, interfaceName: "Ethernet", metric: 100,
  };
  assert.deepEqual(interfaceRoutes([fallback], [rule], visible).get("Ethernet"), ["0.0.0.0/0"]);
});

test("NetBird is named by a unique interface address and installed connections use their saved names", () => {
  const netbird = { installed: true, state: "connected", ip: "100.85.0.2/16" };
  const wt0 = {
    name: "wt0", friendlyName: "wt0", physical: false, kind: "wireGuard",
    addresses: [{ address: "100.85.0.2", prefixLen: 16, family: "Ipv4" }],
  } as const;
  const interfaces = [{ ...wt0, addresses: [...wt0.addresses] }];
  const profiles = [{ id: "corp", name: "Work VPN", backend: "openVpn" }] as const;
  const statuses = [{ profileId: "corp", interfaceName: "tun0", state: "running", message: null }] as const;
  assert.deepEqual([...interfaceLabels(interfaces, profiles, statuses, netbird)], [
    ["wt0", "NetBird"], ["tun0", "Work VPN"],
  ]);
  assert.equal(interfaceLabels([...interfaces, { ...interfaces[0], name: "wg0" }], [], [], netbird).has("wt0"), false);
});
