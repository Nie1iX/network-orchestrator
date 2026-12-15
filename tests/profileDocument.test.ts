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
import { normalizeRuleSelector, simpleRoutingLists, updateSimpleRoutingLists } from "../src/simpleRouting.ts";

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

test("simple routing deletes only the selected occurrences without changing precedence", () => {
  const first = { selectors: ["shared.test", "remove.test", "stay.test"], target: { kind: "direct" } };
  const block = { selectors: ["shared.test"], target: { kind: "block" } };
  const duplicate = { selectors: ["shared.test"], target: { kind: "direct" } };
  const proxy = { selectors: ["shared.test"], target: { kind: "proxy" } };
  const routing = { user: [first, block, duplicate, proxy], base: [] };
  const source = document({ backend: "xray", routing });
  assert.deepEqual(simpleRoutingLists(source), {
    block: "shared.test", direct: "shared.test\nremove.test\nstay.test\nshared.test", proxy: "shared.test",
  });

  const edited = updateSimpleRoutingLists(source, { direct: "stay.test\nshared.test" });
  assert.deepEqual(edited.profile.routing, {
    base: [], user: [{ ...first, selectors: ["shared.test", "stay.test"] }, block, proxy],
  });
});

test("simple routing appends normalized additions in action order after existing rules", () => {
  const direct = { selectors: ["domain:example.test"], target: { kind: "direct" } };
  const block = { selectors: ["keyword:example"], target: { kind: "block" } };
  const base = [{ selectors: ["geoip:private"], target: { kind: "proxy" } }];
  const source = document({ backend: "xray", routing: { user: [direct, block], base } });
  const edited = updateSimpleRoutingLists(source, {
    proxy: "example.test", direct: "https://EXAMPLE.test/a\n192.0.2.0/24",
    block: "example.test\nkeyword:example\nhttps://EXAMPLE.test/b\nregexp:^[a-z]{1,2}\\.test$\n# note, kept",
  });
  assert.deepEqual(edited.profile.routing, {
    base, user: [
      direct, block,
      { selectors: ["domain:example.test", "regexp:^[a-z]{1,2}\\.test$", "# note, kept"], target: { kind: "block" } },
      { selectors: ["192.0.2.0/24"], target: { kind: "direct" } },
      { selectors: ["domain:example.test"], target: { kind: "proxy" } },
    ],
  });
});

test("simple routing preserves saved selector syntax and ignores formatting or line order", () => {
  const selectors = ["  bare.test  ", "# Keep, literally", "regexp:^x{1,2}$", "domain:example.test", "bare.test"];
  const source = document({ backend: "xray", routing: { user: [{ selectors, target: { kind: "proxy" } }], base: [] } });
  assert.equal(simpleRoutingLists(source).proxy, selectors.join("\n"));
  assert.equal(updateSimpleRoutingLists(source, { proxy: " \r\nexample.test\r\nregexp:^x{1,2}$\r\nbare.test\r\n# Keep, literally\r\nbare.test\r\n" }), source);
  assert.equal(updateSimpleRoutingLists(source, {}), source);
});

test("simple routing leaves base, node, interface, qualified and opaque rows hidden and intact", () => {
  const base = [{ selectors: ["drop.test"], target: { kind: "block" } }];
  const visible = { selectors: ["drop.test"], target: { kind: "block" }, port: null, network: null };
  const hidden = [
    { selectors: ["node.test"], target: { kind: "node", endpointKey: "deadbeefdeadbeef" } },
    { selectors: ["interface.test"], target: { kind: "interface", interfaceName: "wg0" } },
    { selectors: ["port.test"], target: { kind: "block" }, port: 443 },
    { selectors: ["transport.test"], target: { kind: "direct" }, network: "udp" },
    { selectors: ["opaque.test"], target: { kind: "proxy", custom: true } },
    { selectors: ["opaque.test"], target: { kind: "proxy" }, custom: true },
    { selectors: ["regexp:line\nbreak"], target: { kind: "block" } },
    "opaque row",
  ];
  const source = document({ backend: "xray", routing: { user: [...hidden.slice(0, 2), visible, ...hidden.slice(2)], base } });
  assert.deepEqual(simpleRoutingLists(source), { block: "drop.test", direct: "", proxy: "" });
  const edited = updateSimpleRoutingLists(source, { block: "" });
  assert.deepEqual(edited.profile.routing, { user: hidden, base });

  const otherBackend = document({ ...source.profile, backend: "mihomo" });
  assert.deepEqual(simpleRoutingLists(otherBackend), { block: "", direct: "", proxy: "" });
  assert.equal(updateSimpleRoutingLists(otherBackend, { block: "new.test" }), otherBackend);
});

test("single-selector normalization keeps explicit selectors and rejects invalid input without echoing it", () => {
  assert.equal(normalizeRuleSelector("https://[2001:db8::1]:443/path"), "2001:db8::1");
  assert.equal(normalizeRuleSelector("2001:db8::/32"), "2001:db8::/32");
  assert.equal(normalizeRuleSelector("geosite:category@attr"), "geosite:category@attr");
  assert.equal(normalizeRuleSelector("BÜCHER.test"), "domain:xn--bcher-kva.test");
  const source = document({ backend: "xray" });
  assert.equal(updateSimpleRoutingLists(source, { direct: " \n\n" }), source);
  assert.deepEqual(updateSimpleRoutingLists(source, { direct: "host.test" }).profile.routing, {
    base: [], user: [{ selectors: ["domain:host.test"], target: { kind: "direct" } }],
  });
  const userOnly = document({ backend: "xray", routing: { user: [] } });
  assert.deepEqual(updateSimpleRoutingLists(userOnly, { direct: "host.test" }).profile.routing, {
    user: [{ selectors: ["domain:host.test"], target: { kind: "direct" } }],
  });
  for (const invalid of ["https://user:secret@example.test", "https://[secret", "ftp://example.test"]) {
    const error = { message: "Enter a site or network without credentials." };
    assert.throws(() => normalizeRuleSelector(invalid), error);
    assert.throws(() => updateSimpleRoutingLists(source, { direct: `new.test\n${invalid}` }), error);
  }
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
