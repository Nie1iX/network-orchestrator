import type { NetBirdState, NetIntentView, NetworkInterface, Profile, RouteEntry, SystemRoute, TunnelStatus } from "./types.ts";

export const defaultPrefix = (destination: string) => destination === "0.0.0.0/0" || destination === "::/0";

export function interfaceRoutes(
  routes: readonly (SystemRoute | RouteEntry)[], intents: readonly NetIntentView[],
  { hideIpv6, hideDefaults }: { hideIpv6: boolean; hideDefaults: boolean },
) {
  // Only fold a unique, managed main-table match for a fully effective rule.
  // Other tables, foreign routes and ambiguous matches stay visible.
  const key = (destination: string, metric: number) => `${destination}|${metric}`;
  const candidates = new Map<string, SystemRoute | null>();
  for (const route of routes) {
    if (!("family" in route) || route.table !== 254 || route.routeType !== "unicast") continue;
    const id = key(route.destination, route.metric ?? 0);
    candidates.set(id, candidates.has(id) ? null : route);
  }
  const covered = new Set<SystemRoute>();
  for (const rule of intents) {
    if (!rule.enabled || rule.status !== "effective" || rule.installed !== rule.destinations.length) continue;
    for (const destination of rule.destinations) {
      const metric = rule.metric || (destination.includes(":") ? 1024 : 0);
      const route = candidates.get(key(destination, metric));
      if (route?.managed && !route.nexthops.length && route.interfaceName &&
          (rule.path.kind === "direct" || rule.path.interface === route.interfaceName)) covered.add(route);
    }
  }

  const groups = new Map<string, Set<string>>();
  for (const route of routes) {
    const system = "family" in route;
    if (system && (route.routeType !== "unicast" || covered.has(route))) continue;
    const destination = system ? route.destination : `${route.destination}/${route.prefixLen}`;
    if ((hideIpv6 && destination.includes(":")) || (hideDefaults && defaultPrefix(destination))) continue;
    for (const hop of system && route.nexthops.length ? route.nexthops : [route]) {
      const name = hop.interfaceName || (hop.interfaceIndex == null ? null : `if${hop.interfaceIndex}`);
      if (name === null) continue;
      const prefixes = groups.get(name);
      if (prefixes) prefixes.add(destination);
      else groups.set(name, new Set([destination]));
    }
  }
  // This is inventory, not FIB evaluation. Preserve overlapping destinations on different links.
  return new Map([...groups].sort(([a], [b]) => a.localeCompare(b)).map(([name, prefixes]) =>
    [name, [...prefixes].sort((a, b) => Number(defaultPrefix(b)) - Number(defaultPrefix(a)))],
  ));
}

export function interfaceLabels(
  interfaces: readonly Pick<NetworkInterface, "name" | "friendlyName" | "kind" | "physical" | "addresses">[],
  profiles: readonly Pick<Profile, "id" | "name" | "backend">[],
  statuses: readonly TunnelStatus[], netbird: NetBirdState | null,
) {
  const names = new Map<string, string>();
  const address = netbird?.state === "connected" ? netbird.ip?.split("/")[0].toLowerCase() : undefined;
  const netbirdLinks = address ? interfaces.filter((link) =>
    !link.physical && link.addresses.some((ip) => ip.address.toLowerCase() === address),
  ) : [];
  for (const { name, friendlyName, kind } of interfaces) {
    if (friendlyName && friendlyName !== name) names.set(name, friendlyName);
    else if (typeof kind !== "string" && kind.other === "Tailscale") names.set(name, "Tailscale");
  }
  if (netbirdLinks.length === 1) names.set(netbirdLinks[0].name, "NetBird");
  const running = new Map<string, string | null>();
  const profileNames = new Map(profiles.filter((profile) => profile.backend !== "none").map(({ id, name }) => [id, name]));
  for (const { profileId, state, interfaceName } of statuses) {
    const name = profileNames.get(profileId);
    if (name && state === "running" && interfaceName) {
      running.set(interfaceName, running.has(interfaceName) ? null : name);
    }
  }
  for (const [link, name] of running) if (name) names.set(link, name);
  return names;
}
