import assert from "node:assert/strict";
import test from "node:test";
import { SandboxBackend } from "../src/sandbox/backend.ts";
import type { AlwaysOnListResult, BackendAvailability, Profile, RouteEntry, RouteLookupResult, ServiceCheck, ServiceCheckResult, TunnelStatus } from "../src/types.ts";

import { explainProfileDocument } from "../src/sandbox/routeExplanation.ts";
import { rebaseSubscriptionDraft, setDocumentValue, type ProfileDocument } from "../src/profileDocument.ts";

const routeDocument = (profile: ProfileDocument["profile"]): ProfileDocument =>
  ({ version: 1, profile: { backend: "xray", ...profile } });
const firstNodeKey = (profile: Profile): string => {
  const target = profile.routing.user.map((rule) => rule.target)
    .find((value): value is Extract<typeof value, { kind: "node" }> => value.kind === "node");
  if (!target) throw new Error("Expected a synthetic node routing rule");
  return target.endpointKey;
};


test("offline explanation evaluates canonical user rules before base rules", () => {
  const result = explainProfileDocument(routeDocument({
    routing: {
      user: [
        { selectors: ["domain:example.test"], target: { kind: "direct" } },
        { selectors: ["10.4.0.0/16"], target: { kind: "block" } },
      ],
      base: [{ selectors: ["domain:example.test"], target: { kind: "block" } }],
    },
  }), "www.example.test");
  assert.equal(result.outbound, "direct");
  assert.equal(result.policyPath, "/profile/routing/user/0");
  assert.equal(explainProfileDocument(routeDocument({
    routing: { user: [], base: [{ selectors: ["10.4.0.0/16"], target: { kind: "block" } }] },
  }), "10.4.2.1").outbound, "block");
});

test("offline explanation stops at an unknown higher-priority DNS-dependent rule", () => {
  const result = explainProfileDocument(routeDocument({
    xrayDomainStrategy: "ipIfNonMatch",
    routing: {
      user: [
        { selectors: ["geoip:private"], target: { kind: "block" } },
        { selectors: ["domain:example.test"], target: { kind: "direct" } },
      ],
      base: [],
    },
  }), "example.test");
  assert.equal(result.outbound, "unknown");
  assert.equal(result.certainty, "probable");
  assert.equal(result.policyPath, "/profile/routing/user/0");
  assert.equal(result.matchedSelector, "geoip:private");
  assert.ok(result.steps.some((step) => step.outcome === "unknown"));
});

test("canonical rules preserve explicit order without target-based precedence", () => {
  const document = routeDocument({
    routing: { user: [
      { selectors: ["domain:github.com"], target: { kind: "node", endpointKey: "dev" } },
      { selectors: ["domain:github.com"], target: { kind: "direct" } },
    ], base: [] },
  });
  const result = explainProfileDocument(document, "github.com");
  assert.equal(result.outbound, "proxy");
  assert.equal(result.endpointKey, "dev");
  assert.equal(result.policyPath, "/profile/routing/user/0");
});

test("routing policy updates atomically preserve layer order and reject stale revisions", () => {
  const backend = new SandboxBackend();
  const profile = (backend.invoke("get_profiles") as Profile[]).find((item) => item.id === "xray")!;
  const snapshot = backend.invoke("get_profile_document", { id: profile.id }) as { revision: string };
  const routing = {
    user: [{ selectors: ["domain:user.example"], target: { kind: "direct" as const } }],
    base: [{ selectors: ["geoip:private"], target: { kind: "block" as const } }],
  };
  backend.invoke("set_routing_policy", {
    profileId: profile.id, routing, privateLanDirect: true, expectedRevision: snapshot.revision,
  });
  const saved = (backend.invoke("get_profiles") as Profile[]).find((item) => item.id === profile.id)!;
  assert.deepEqual(saved.routing, routing);
  assert.equal(saved.privateLanDirect, true);
  assert.throws(() => backend.invoke("set_routing_policy", {
    profileId: profile.id, routing: { user: [], base: [] }, privateLanDirect: false,
    expectedRevision: snapshot.revision,
  }), /profile changed/);
});

test("save after subscription refresh keeps both routing edits and fresh metadata", () => {
  const backend = new SandboxBackend();
  backend.invoke("set_subscription_backups", { profileId: "xray", backupKeys: [] });
  type Snapshot = { document: ProfileDocument; revision: string; endpoints: Parameters<typeof rebaseSubscriptionDraft>[3] };
  const get = () => backend.invoke("get_profile_document", { id: "xray" }) as Snapshot;
  const before = get();
  const draft = setDocumentValue(before.document, "/profile/routing/user", [
    { selectors: ["full:office.test"], target: { kind: "direct" } },
  ]);
  backend.invoke("refresh_subscription", { id: "xray" });
  assert.throws(() => backend.invoke("save_profile_document", {
    id: "xray", document: draft, expectedRevision: before.revision,
  }), /profile changed/i);
  const refreshed = get();
  assert.notDeepEqual(refreshed.document.profile.subscription, before.document.profile.subscription);
  const rebased = rebaseSubscriptionDraft(before.document, draft, refreshed.document, refreshed.endpoints);
  assert.ok(rebased);
  const saved = backend.invoke("save_profile_document", {
    id: "xray", document: rebased, expectedRevision: refreshed.revision,
  }) as Snapshot;
  assert.deepEqual(saved.document.profile.routing, draft.profile.routing);
  assert.deepEqual(saved.document.profile.subscription, refreshed.document.profile.subscription);
});

test("changing a subscription URL keeps the active profile and rejects stale drafts without revealing the URL", () => {
  const backend = new SandboxBackend();
  const id = "xray";
  backend.invoke("connect_profile", { id });
  const statuses = backend.invoke("get_tunnel_statuses");
  const get = () => backend.invoke("get_profile_document", { id }) as { document: ProfileDocument; revision: string; endpoints: unknown };
  const before = get();
  const noSubscription = (backend.invoke("get_profiles") as Profile[]).find((profile) => profile.id === "wg")!;
  assert.throws(() => backend.invoke("set_subscription_url", { id: noSubscription.id, url: "https://new.example.test/sub" }));
  assert.throws(() => backend.invoke("set_subscription_url", { id, url: "file:///tmp/config" }), /valid HTTP or HTTPS/);
  assert.equal(get().revision, before.revision);

  const url = "https://new.example.test/sub?key=private-fixture";
  backend.invoke("set_subscription_url", { id, url });
  const after = get();
  assert.throws(() => backend.invoke("save_profile_document", { id, document: before.document, expectedRevision: before.revision }), /profile changed/i);
  assert.deepEqual(after.document, before.document);
  assert.deepEqual(after.endpoints, before.endpoints);
  assert.deepEqual(backend.invoke("get_tunnel_statuses"), statuses);
  assert.equal(JSON.stringify(backend.invoke("get_profiles")).includes(url), false);
  assert.equal(JSON.stringify(after).includes(url), false);
});

test("offline explanation does not invent Xray routing for other backends", () => {
  assert.throws(() => explainProfileDocument(routeDocument({
    backend: "mihomo",
    routing: { user: [{ selectors: ["domain:example.test"], target: { kind: "direct" } }], base: [] },
  }), "example.test"), Error);
});
test("share-link import derives a name and keeps networking unchanged", () => {
  const backend = new SandboxBackend();
  const routes = backend.invoke("get_routes");
  const statuses = backend.invoke("get_tunnel_statuses");
  const result = backend.invoke("import_share_link", {
    link: "  vless://synthetic-private-id@node.test:443?security=tls#Lab%20Node  ", name: "",
  }) as { profiles: Profile[] };
  const imported = result.profiles.at(-1)!;
  assert.equal(imported.name, "Lab Node");
  assert.equal(imported.backend, "xray");
  assert.equal(imported.autoConnect, false);
  assert.equal(imported.useSystemProxy, false);
  assert.equal(imported.subscription, null);
  assert.deepEqual(backend.invoke("get_routes"), routes);
  assert.deepEqual(backend.invoke("get_tunnel_statuses").filter((s: TunnelStatus) => s.profileId !== imported.id), statuses);
  assert.equal(JSON.stringify(result).includes("synthetic-private-id"), false);
  assert.throws(() => backend.invoke("import_share_link", { link: "https://node.test/private-token" }), /unsupported share link/);
});

test("dialog confirmations and always-on use the same IPC contract as Tauri", () => {
  const backend = new SandboxBackend();
  assert.equal(backend.invoke("plugin:dialog|message", { buttons: "OkCancel" }), "Ok");
  assert.equal(backend.invoke("plugin:dialog|message", { buttons: "YesNo" }), "Yes");
  assert.equal(backend.invoke("plugin:dialog|message", { buttons: { OkCancelCustom: ["Proceed", "Cancel"] } }), "Proceed");
  backend.invoke("set_always_on_profile", { id: "wg" });
  backend.invoke("remove_always_on_profile", { kind: "wireGuard", profileId: "wg" });
  assert.deepEqual((backend.invoke("get_always_on_profiles") as AlwaysOnListResult).profiles, []);
});

test("boot enrollment accepts both TUN backends but not a local proxy", () => {
  const backend = new SandboxBackend();
  for (const [id, kind] of [["xray", "xrayTun"], ["mihomo", "mihomoTun"]]) {
    assert.deepEqual(backend.invoke("set_always_on_profile", { id }), { stored: true, active: true });
    const list = backend.invoke("get_always_on_profiles") as AlwaysOnListResult;
    assert.deepEqual(list.profiles, [{ profileId: id, kind, enabled: true }]);
    assert.deepEqual(backend.invoke("remove_always_on_profile", { kind, profileId: id }),
      { removed: true, disconnected: true });
  }
  assert.deepEqual((backend.invoke("get_always_on_profiles") as AlwaysOnListResult).profiles, []);
  const { profiles } = backend.invoke("import_share_link", {
    link: "vless://synthetic-private-id@node.test:443?security=tls#Proxy", name: "",
  }) as { profiles: Profile[] };
  const proxy = profiles.at(-1)!;
  assert.equal(proxy.xrayMode, "socks");
  assert.throws(() => backend.invoke("set_always_on_profile", { id: proxy.id }), /does not support always-on/);
});

test("imported proxy profiles receive distinct synthetic listener ports", () => {
  const backend = new SandboxBackend();
  backend.invoke("import_subscription");
  const profiles = backend.invoke("get_profiles") as Profile[];
  const ports = profiles.filter((p) => p.backend === "xray").flatMap((p) => [p.xraySocksPort, p.xrayHttpPort]);
  assert.equal(new Set(ports).size, ports.length);
});

test("connecting and disconnecting changes only synthetic routes, with longest-prefix lookup", () => {
  const backend = new SandboxBackend();
  const before = backend.invoke("get_routes") as RouteEntry[];
  backend.invoke("connect_profile", { id: "wg" });
  assert.equal((backend.invoke("get_routes") as RouteEntry[]).length, before.length + 1);
  const lookup = backend.invoke("lookup_destination", { dest: "10.77.0.9" }) as RouteLookupResult;
  assert.equal(lookup.interfaceName, "wg-home");
  backend.invoke("disconnect_profile", { id: "wg" });
  assert.deepEqual(backend.invoke("get_routes"), before);
});

test("destructive or unknown native commands fail closed", () => {
  const backend = new SandboxBackend();
  for (const command of ["set_interface_state", "restart_elevated", "plugin:process|restart", "not_a_command"]) {
    assert.throws(() => backend.invoke(command), /disabled in sandbox/);
  }
});

test("managed Xray install toggles the managed backend without touching the host", () => {
  const backend = new SandboxBackend();
  const missing = (backend.invoke("get_backend_availability") as BackendAvailability[]).find((b) => b.backend === "xray");
  assert.equal(missing?.available, false);
  const path = backend.invoke("install_managed_xray") as string;
  assert.match(path, /xray$/);
  const installed = (backend.invoke("get_backend_availability") as BackendAvailability[]).find((b) => b.backend === "xray");
  assert.equal(installed?.source, "managed");
  assert.equal(installed?.available, true);
  backend.invoke("remove_managed_xray");
  const removed = (backend.invoke("get_backend_availability") as BackendAvailability[]).find((b) => b.backend === "xray");
  assert.equal(removed?.source, null);
});

test("synthetic Mihomo profile exposes native groups and changes only sandbox state", () => {
  const backend = new SandboxBackend();
  const profile = (backend.invoke("get_profiles") as Profile[]).find((item) => item.id === "mihomo")!;
  assert.equal(profile.backend, "mihomo");
  assert.equal(profile.mihomo?.entryGroup, "Auto");
  const groups = backend.invoke("get_mihomo_groups", { id: profile.id }) as { name: string; members: string[] }[];
  assert.ok(groups.some((group) => group.name === "Auto" && group.members.includes("Netherlands")));
  backend.invoke("connect_profile", { id: profile.id });
  assert.equal((backend.invoke("get_tunnel_statuses") as TunnelStatus[]).find((item) => item.profileId === profile.id)?.state, "running");
  backend.invoke("disconnect_profile", { id: profile.id });
  assert.equal((backend.invoke("get_tunnel_statuses") as TunnelStatus[]).find((item) => item.profileId === profile.id)?.state, "stopped");
});

test("saving a synthetic Mihomo document retains backend and selected options", () => {
  const backend = new SandboxBackend();
  const edit = backend.invoke("get_profile_for_edit", { id: "mihomo" }) as { profile: Profile; revision: string };
  const updated = backend.invoke("save_mihomo_document", {
    profile: { ...edit.profile, mihomo: { ...edit.profile.mihomo!, entryGroup: "Auto" } },
    expectedRevision: edit.revision,
    document: "proxies: []\nproxy-groups: []",
  }) as Profile[];
  assert.equal(updated.find((item) => item.id === "mihomo")?.mihomo?.entryGroup, "Auto");
});

test("synthetic Mihomo component is optional and explicitly installed", () => {
  const backend = new SandboxBackend();
  const availability = () => (backend.invoke("get_backend_availability") as BackendAvailability[]).find((item) => item.backend === "mihomo");
  assert.equal(availability()?.available, false);
  backend.invoke("install_managed_mihomo");
  assert.equal(availability()?.source, "managed");
  backend.invoke("remove_managed_mihomo");
  assert.equal(availability()?.available, false);
});

test("profile responses cannot mutate stored fixtures; active profiles cannot be deleted", () => {
  const backend = new SandboxBackend();
  const profiles = backend.invoke("get_profiles") as Profile[];
  profiles[0].name = "Changed outside backend";
  assert.equal((backend.invoke("get_profiles") as Profile[])[0].name, "QA WireGuard");
  backend.invoke("connect_profile", { id: "wg" });
  assert.throws(() => backend.invoke("delete_profile", { id: "wg" }), /Disconnect/);
  assert.throws(() => backend.invoke("connect_profile", { id: "wg" }), /already running/);
});

test("OpenVPN credential flow is simulated without launching a process", () => {
  const backend = new SandboxBackend();
  assert.throws(() => backend.invoke("connect_profile", { id: "ovpn" }));
  assert.throws(() => backend.invoke("connect_openvpn_with_credentials", { id: "ovpn", username: "qa", password: "synthetic" }));
  assert.equal((backend.invoke("get_tunnel_statuses") as TunnelStatus[]).find((s) => s.profileId === "ovpn")!.state, "stopped");
  const status = backend.invoke("connect_openvpn_with_credentials", {
    id: "ovpn", credentials: { authUserPass: { username: "qa", password: "synthetic" } }, remember: false,
  }) as TunnelStatus;
  assert.equal(status.state, "running");
  assert.equal((backend.invoke("get_tunnel_statuses") as TunnelStatus[]).find((s) => s.profileId === "ovpn")!.state, "running");
  backend.invoke("disconnect_profile", { id: "ovpn" });
  assert.throws(() => backend.invoke("connect_profile", { id: "ovpn" }));
});

test("service results cannot be attributed to a URL changed during a manual check", async () => {
  const backend = new SandboxBackend();
  const p = (backend.invoke("get_profiles") as Profile[]).find((p) => p.subscription)!;
  const check: ServiceCheck = {
    id: "service-race", name: "Synthetic service", url: "https://service.example/first",
    endpointKey: firstNodeKey(p), background: false,
  };
  backend.invoke("set_xray_service_checks", { profileId: p.id, checks: [check] });
  const initial = await backend.invoke("run_xray_service_checks", { profileId: p.id }) as ServiceCheckResult[];
  assert.equal(initial[0].outcome, "http");

  const pending = backend.invoke("run_xray_service_checks", { profileId: p.id }) as Promise<ServiceCheckResult[]>;
  backend.invoke("set_xray_service_checks", {
    profileId: p.id, checks: [{ ...check, url: "https://service.example/changed" }],
  });
  await assert.rejects(pending);
});

test("a stale ordinary profile edit rejects newer dedicated service settings", () => {
  const backend = new SandboxBackend();
  const { profile: stale, revision } = backend.invoke("get_profile_for_edit", { id: "xray" }) as { profile: Profile; revision: string };
  const check: ServiceCheck = {
    id: "service-preserved", name: "Synthetic service", url: "https://service.example/health",
    endpointKey: firstNodeKey(stale), background: false,
  };
  backend.invoke("set_xray_service_checks", { profileId: stale.id, checks: [check] });
  stale.name = "Edited ordinary name";
  assert.throws(() => backend.invoke("save_profile", { profile: stale, expectedRevision: revision }), /profile changed/);
  const saved = (backend.invoke("get_profiles") as Profile[]).find((p) => p.id === stale.id)!;
  assert.notEqual(saved.name, "Edited ordinary name");
  assert.deepEqual(saved.xrayServiceChecks, [check]);
});
