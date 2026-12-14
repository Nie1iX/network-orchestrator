import assert from "node:assert/strict";
import test from "node:test";
import {
  buildProfileGraph,
  changeRoutingRuleLayer,
  connectDocumentNode,
  documentDiff,
  moveRoutingRule,
  parseProfileDocument,
  rebaseSubscriptionDraft,
  removeDocumentValue,
  setDocumentValue,
  validateEndpointReferences,
  type ProfileDocument,
} from "../src/profileDocument.ts";

const document = (profile: Record<string, unknown>): ProfileDocument =>
  ({ version: 1, profile }) as ProfileDocument;
const endpoints = [
  { key: "aabb001122334455", name: "Alpha", active: true, protocol: "vless", isBackup: false, isMissing: false },
  { key: "aabb001122334455", name: "Alias", active: false, protocol: "vmess", isBackup: false, isMissing: false },
];

test("invalid JSON is retained as a safe parse issue, not thrown", () => {
  const parsed = parseProfileDocument('{"secret":"never echo this"');
  assert.equal(parsed.document, null);
  assert.equal(parsed.issues[0]?.severity, "error");
  assert.equal(JSON.stringify(parsed.issues).includes("never echo this"), false);
});

test("non-finite JSON numbers are rejected instead of silently normalizing", () => {
  const parsed = parseProfileDocument('{"version":1,"profile":{"port":1e999}}');
  assert.equal(parsed.document, null);
});

test("graph marks duplicate endpoint keys ambiguous without exposing credentials", () => {
  const graph = buildProfileGraph(document({ routing: { user: [{ selectors: ["domain:bank.test"], target: { kind: "node", endpointKey: endpoints[0]!.key }, password: "secret" }] } }), endpoints);
  assert.ok(graph.issues.some((issue) => issue.path === "/profile/routing/user/0/target/endpointKey" && /ambiguous/i.test(issue.message)));
  assert.equal(graph.nodes.some((node) => node.label.includes("secret") || node.detail.includes("secret")), false);
});

test("graph preserves routing rule order and opaque source settings", () => {
  const source = document({ routing: { rules: [{ outboundTag: "proxy" }, { outboundTag: "block" }] }, customSource: { nested: [1, { keep: true }] } });
  const graph = buildProfileGraph(source, []);
  const opaque = graph.nodes.find((node) => node.path === "/profile/customSource");
  assert.ok(opaque);
  assert.equal(opaque.editable, false);
  const edited = setDocumentValue(source, "/profile/customSource/nested/1/keep", false);
  assert.deepEqual((edited.profile.routing as { rules: unknown[] }).rules, (source.profile.routing as { rules: unknown[] }).rules);
  assert.deepEqual(edited.profile.customSource, { nested: [1, { keep: false }] });
});

test("patches use JSON pointers and diff reports paths only", () => {
  const before = document({ nested: { value: "private" }, list: [1, 2, 3] });
  const after = setDocumentValue(before, "/profile/nested/value", "changed");
  assert.deepEqual(documentDiff(before, after), ["/profile/nested/value"]);
  assert.equal(JSON.stringify(documentDiff(before, after)).includes("private"), false);
  assert.deepEqual(removeDocumentValue(after, "/profile/list/1").profile.list, [1, 3]);
});

test("patch rejects inherited prototype paths without polluting objects", () => {
  try {
    assert.throws(() => setDocumentValue(document({}), "/profile/__proto__/polluted", true), /exist/i);
  } finally {
    delete (Object.prototype as Record<string, unknown>).polluted;
  }
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test("canonical routing target edits retain all other rule values", () => {
  const source = document({ routing: { user: [{ selectors: ["a.test"], target: { kind: "direct" }, extra: { keep: 1 } }], base: [] } });
  const edited = connectDocumentNode(source, "/profile/routing/user/0", "block");
  assert.deepEqual((edited.profile.routing as { user: unknown[] }).user, [{ selectors: ["a.test"], target: { kind: "block" }, extra: { keep: 1 } }]);
});

test("missing endpoint references are reported", () => {
  const graph = buildProfileGraph(document({ routing: { user: [{ selectors: ["domain:bank.test"], target: { kind: "node", endpointKey: "deadbeefdeadbeef" } }] } }), endpoints);
  assert.ok(graph.issues.some((issue) => issue.path === "/profile/routing/user/0/target/endpointKey" && issue.severity === "error"));
});

test("minimal defaults do not create empty feature or target nodes", () => {
  const graph = buildProfileGraph(document({
    backend: "xray", routes: [], routing: { base: [], user: [] }, xrayProxyExits: [], xrayServiceChecks: [],
    subscription: { activeKey: endpoints[0]!.key, backupKeys: [], poolKeys: [], nodePool: null },
  }), [endpoints[0]!, { ...endpoints[1]!, key: "unused" }]);
  assert.deepEqual(graph.nodes.filter((node) => node.kind === "endpoint").map((node) => node.label), ["Alpha"]);
  assert.equal(graph.nodes.some((node) => ["/profile/routes", "/profile/xrayDns", "/profile/subscription/nodePool", "/targets/direct"].includes(node.path)), false);
});

test("referenced pool endpoints are connected while unused endpoints stay hidden", () => {
  const catalog = [endpoints[0]!, { ...endpoints[1]!, key: "second" }, { ...endpoints[1]!, key: "unused" }];
  const graph = buildProfileGraph(document({ xrayProxyExits: [{ name: "Pool", target: { kind: "pool", endpointKeys: [catalog[0]!.key, "second"] } }] }), catalog);
  assert.equal(graph.nodes.filter((node) => node.kind === "endpoint").length, 2);
  assert.equal(graph.edges.filter((edge) => edge.label === "pool member").length, 2);
});

test("saved missing proxy pool members warn by name and cannot be bound to a new exit", () => {
  const missing = { ...endpoints[0]!, key: "deadbeefdeadbeef", name: "Old exit", isMissing: true, active: false };
  const path = "/profile/xrayProxyExits/0/target/endpointKeys/0";
  const saved = document({ xrayProxyExits: [{ name: "work", target: { kind: "pool", endpointKeys: [missing.key] } }] });
  const unrelated = setDocumentValue(saved, "/profile/routing", { user: [{ selectors: ["domain:example.test"], target: { kind: "block" } }], base: [] });
  const [retained] = validateEndpointReferences(unrelated, [missing], saved);
  assert.equal(retained?.severity, "warning");
  assert.deepEqual(retained?.proxyExit, { exit: "work", node: "Old exit" });

  const [legacy] = validateEndpointReferences(unrelated, [], saved);
  assert.equal(legacy?.severity, "warning");
  assert.deepEqual(legacy?.proxyExit, { exit: "work", node: missing.key });

  const newExit = setDocumentValue(unrelated, "/profile/xrayProxyExits/0/name", "new-exit");
  assert.equal(validateEndpointReferences(newExit, [missing], saved)[0]?.severity, "error");
  const invalid = setDocumentValue(unrelated, path, "abad1deaabad1dea");
  assert.equal(validateEndpointReferences(invalid, [], saved)[0]?.severity, "error");
  const restored = { ...missing, isMissing: false };
  assert.deepEqual(validateEndpointReferences(unrelated, [restored], saved), []);
  assert.equal(validateEndpointReferences(unrelated, [restored, restored], saved)[0]?.severity, "error");
});

test("missing used endpoint remains visible with an issue", () => {
  const graph = buildProfileGraph(document({ routing: { user: [{ selectors: [], target: { kind: "node", endpointKey: "missing" } }] } }), []);
  assert.ok(graph.issues.some((issue) => issue.path === "/profile/routing/user/0/target/endpointKey"));
  assert.ok(graph.nodes.some((node) => node.path === "/profile/routing/user/0"));
});

test("custom DNS and incomplete added entries remain visible", () => {
  const graph = buildProfileGraph(document({
    xrayDns: { servers: [], fakeDns: true, queryStrategy: null },
    routing: { user: [{ selectors: [], target: { kind: "proxy" } }], base: [] },
    xrayServiceChecks: [{ name: "", endpointKey: "" }],
  }), []);
  assert.ok(graph.nodes.some((node) => node.path === "/profile/xrayDns"));
  assert.ok(graph.nodes.some((node) => node.path === "/profile/routing/user/0"));
  assert.ok(graph.nodes.some((node) => node.path === "/profile/xrayServiceChecks/0"));
});

test("backup and verified pool references include only their members", () => {
  const catalog = [endpoints[0]!, { ...endpoints[1]!, key: "second" }, { ...endpoints[1]!, key: "unused" }];
  const graph = buildProfileGraph(document({ subscription: {
    activeKey: catalog[0]!.key, backupKeys: [{ key: "second", name: "Backup" }],
    poolKeys: [{ key: "missing", name: "Missing" }],
  } }), catalog);
  assert.equal(graph.nodes.filter((node) => node.kind === "endpoint" && node.path.startsWith("/endpoints/")).length, 2);
  assert.ok(graph.issues.some((issue) => issue.path === "/profile/subscription/poolKeys/0/key"));
  assert.ok(graph.edges.some((edge) => edge.path === "/profile/subscription/poolKeys/0/key"));
});

test("unknown nonempty DNS configuration is retained", () => {
  const graph = buildProfileGraph(document({ xrayDns: { servers: [], fakeDns: false, custom: { enabled: true } } }), []);
  assert.ok(graph.nodes.some((node) => node.path === "/profile/xrayDns"));
});

test("serialized null optional sections and empty routing do not create placeholders", () => {
  const graph = buildProfileGraph(document({
    backend: "xray", subscription: null, xrayDns: null, xrayProxyExits: null,
    xrayServiceChecks: [], routes: [], routing: { base: [], user: [] },
  }), []);
  assert.deepEqual(graph.nodes.map((node) => node.path), ["/profile"]);
});

test("unset subscription options do not become functional blocks", () => {
  const graph = buildProfileGraph(document({
    subscription: { activeKey: endpoints[0]!.key, refreshIntervalMinutes: null, autoReturnPrimary: true },
  }), [endpoints[0]!]);
  assert.ok(graph.nodes.some((node) => node.path === "/profile/subscription"));
  assert.equal(graph.nodes.some((node) => node.path === "/profile/subscription/refreshIntervalMinutes"), false);
});

test("Mihomo graph shows configured selections without exposing unused groups or secrets", () => {
  const graph = buildProfileGraph(document({
    backend: "mihomo",
    mihomo: { mode: "proxy", mixedPort: 7890, entryGroup: "Auto", groupSelections: { Auto: "Netherlands" } },
  }), []);
  const labels = graph.nodes.map((node) => node.label);
  assert.ok(labels.includes("Auto"));
  assert.ok(labels.includes("Netherlands"));
  assert.ok(!labels.includes("Unused"));
  assert.ok(!JSON.stringify(graph).includes("password"));
});

test("canonical routing graph preserves layer order and supports in-place target edits", () => {
  const second = { selectors: ["domain:local.test"], target: { kind: "node", endpointKey: "deadbeefdeadbeef" } };
  const base = [{ selectors: ["geoip:private"], target: { kind: "block" } }];
  const source = document({ routing: { user: [
    { selectors: ["domain:work.test"], target: { kind: "direct" } }, second,
  ], base } });
  const graph = buildProfileGraph(source, []);
  const rules = graph.nodes.filter((node) => node.kind === "selector");
  assert.deepEqual(rules.map((node) => node.path), [
    "/profile/routing/user/0", "/profile/routing/user/1", "/profile/routing/base/0",
  ]);
  assert.equal(rules[0]!.detail, "domain:work.test");
  assert.ok(graph.issues.some((issue) => issue.path === "/profile/routing/user/1/target/endpointKey"));
  const changed = connectDocumentNode(source, rules[0]!.path, "block");
  assert.deepEqual(changed.profile.routing, { base, user: [
    { selectors: ["domain:work.test"], target: { kind: "block" } }, second,
  ] });
});
test("moving a rule shifts intervening rules without changing their relative priority", () => {
  const first = { selectors: ["one"], target: { kind: "direct" } };
  const second = { selectors: ["two"], target: { kind: "block" } };
  const third = { selectors: ["three"], target: { kind: "proxy" } };
  const source = document({ routing: { user: [first, second, third], base: [] } });
  const moved = moveRoutingRule(source, "user", 0, 2);
  assert.deepEqual(moved.profile.routing, { user: [second, third, first], base: [] });
  assert.deepEqual(moveRoutingRule(moved, "user", 2, -2).profile.routing, source.profile.routing);
  const layered = changeRoutingRuleLayer(moved, "user", 0, "base");
  assert.deepEqual(layered.profile.routing, { user: [third, first], base: [second] });
  assert.deepEqual(changeRoutingRuleLayer(layered, "base", 0, "base").profile.routing, layered.profile.routing);
});

test("rewiring an interface preserves its DNS family and traffic conditions", () => {
  const source = document({ routing: { base: [], user: [{
    selectors: ["domain:corp.test"], port: 443, network: "tcp",
    target: { kind: "interface", interfaceName: "wg0", domainStrategy: "ForceIPv4" },
  }] } });
  const changed = connectDocumentNode(source, "/profile/routing/user/0", "interface:wg1");
  assert.deepEqual(changed.profile.routing, { base: [], user: [{
    selectors: ["domain:corp.test"], port: 443, network: "tcp",
    target: { kind: "interface", interfaceName: "wg1", domainStrategy: "ForceIPv4" },
  }] });
});

test("known missing servers stay editable without accepting unknown references", () => {
  const missing = { ...endpoints[0]!, key: "1111111111111111", name: "Unavailable", active: false, isMissing: true };
  const graph = buildProfileGraph(document({
    backend: "xray",
    routing: { base: [], user: [{
      selectors: ["domain:bank.test"],
      target: { kind: "node", endpointKey: missing.key, missing: true },
    }] },
    subscription: { activeKey: endpoints[0]!.key, backupKeys: [{ key: missing.key }] },
  }), [endpoints[0]!, missing]);
  assert.deepEqual(graph.issues.map(({ path, severity }) => ({ path, severity })), [
    { path: "/profile/routing/user/0/target/endpointKey", severity: "warning" },
    { path: "/profile/subscription/backupKeys/0/key", severity: "warning" },
  ]);
});

test("rebasing retains a disappeared pin without undoing unrelated rule edits", () => {
  const missing = { ...endpoints[0]!, isMissing: true, active: false };
  const pin = { selectors: ["domain:bank.test"], target: { kind: "node", endpointKey: missing.key, missing: false } };
  const direct = { selectors: ["domain:office.test"], target: { kind: "direct" } };
  const before = document({ id: "profile", backend: "xray", subscription: {}, routing: { base: [], user: [pin] } });
  const draft = setDocumentValue(before, "/profile/routing/user", [pin, direct]);
  const refreshed = setDocumentValue(before, "/profile/routing/user/0/target/missing", true);
  const rebased = rebaseSubscriptionDraft(before, draft, refreshed, [missing]);
  assert.deepEqual(rebased?.profile.routing, {
    base: [], user: [{ ...pin, target: { ...pin.target, missing: true } }, direct],
  });
});

test("rebasing does not reorder competing edits to the same rule list", () => {
  const rule = { selectors: ["domain:bank.test"], target: { kind: "proxy" } };
  const before = document({ id: "profile", backend: "xray", subscription: {}, routing: { base: [], user: [rule] } });
  const draft = setDocumentValue(before, "/profile/routing/user/0/target/kind", "direct");
  const competing = setDocumentValue(before, "/profile/routing/user/0/target/kind", "block");
  assert.equal(rebaseSubscriptionDraft(before, draft, competing, []), null);
});

test("rebasing refuses to move opaque DNS references on a newer revision", () => {
  const before = document({
    id: "profile", backend: "xray", subscription: { lastRefreshAtUnix: 1 },
    xrayDns: { servers: [{ address: "vault:first" }, { address: "vault:second" }] },
  });
  const refreshed = setDocumentValue(before, "/profile/subscription/lastRefreshAtUnix", 2);
  const draft = setDocumentValue(before, "/profile/xrayDns/servers", [{ address: "vault:second" }, { address: "vault:first" }]);
  assert.equal(rebaseSubscriptionDraft(before, draft, refreshed, []), null);
});
