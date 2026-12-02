import type { AlwaysOnKind, Profile } from "./types.ts";

export function alwaysOnKind(profile: Profile): AlwaysOnKind | null {
  switch (profile.backend) {
    case "wireGuard": return "wireGuard";
    case "none": return "staticRoutes";
    case "xray": return profile.xrayMode === "tun" ? "xrayTun" : null;
    case "mihomo": return (profile.mihomo?.mode ?? "tun") === "tun" ? "mihomoTun" : null;
    default: return null;
  }
}
