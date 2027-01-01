import { fullRoutes } from "./wireguard.js";
import { randomUUID } from "node:crypto";
import { build } from "plist";

export function deviceLabel(name, type) {
  const fallback = type === "iPad" ? "iPad" : "iPhone";
  const clean = name.normalize("NFKC").trim();
  // Avoid copying common hardware identifiers or key-shaped input from a label.
  if (
    /(?:imei|udid|serial|seriennummer|privatekey|presharedkey|password|token)|(?:[a-f0-9]{2}[:-]){5}[a-f0-9]{2}|[0-9]{14,}|[a-z0-9+/=_-]{32,}/i.test(
      clean,
    )
  )
    return fallback;
  const replacements = {
    ä: "ae",
    ö: "oe",
    ü: "ue",
    Ä: "Ae",
    Ö: "Oe",
    Ü: "Ue",
    ß: "ss",
    ẞ: "SS",
  };
  return (
    clean
      .replace(/[äöüÄÖÜßẞ]/g, (c) => replacements[c])
      .normalize("NFKD")
      .replace(/\p{M}/gu, "")
      .replace(/[^a-zA-Z0-9]+/g, "-")
      .slice(0, 60)
      .replace(/^-+|-+$/g, "") || fallback
  );
}

function tunnel(variant, config, uuid, identifier, ssid) {
  const remote = config.match(/^Endpoint = (\S+)$/m)?.[1];
  if (!remote) throw Error("Missing endpoint");
  const vpn = {
    AuthenticationMethod: "Password",
    RemoteAddress: remote,
    OnDemandEnabled: variant === "local" ? 1 : 0,
  };
  if (variant === "local")
    vpn.OnDemandRules = [
      {
        Action: "Disconnect",
        InterfaceTypeMatch: "WiFi",
        SSIDMatch: [ssid],
      },
      { Action: "Connect", InterfaceTypeMatch: "WiFi" },
      { Action: "Connect", InterfaceTypeMatch: "Cellular" },
    ];

  return {
    PayloadVersion: 1,
    PayloadDisplayName: variant,
    PayloadType: "com.apple.vpn.managed",
    PayloadUUID: uuid,
    PayloadIdentifier: identifier,
    UserDefinedName: variant,
    VPNType: "VPN",
    VPNSubType: "com.wireguard.ios",
    VendorConfig: { WgQuickConfig: config },
    VPN: vpn,
  };
}

export function newCombinedProfile() {
  return { profile: randomUUID(), local: randomUUID(), full: randomUUID() };
}

export function appleWireGuard(d, variant, config, env = {}) {
  const ssid = env.WG_HOME_SSID ?? "HomeWiFi";
  if (!ssid || Buffer.byteLength(ssid) > 32 || /[\p{Cc}\p{Cs}]/u.test(ssid))
    throw Error("Invalid home SSID");
  if (!["local", "full", "combined"].includes(variant))
    throw Error("Invalid profile variant");
  const ids = d.wg.appleProfiles[variant];
  const identifier =
    (env.PROFILE_PREFIX ?? "org.example") + ".wireguard." + ids.profile;
  const combined = variant === "combined";
  let content;
  if (combined) {
    // Use one validated home configuration for both tunnels, including the same peer keys.
    const routes = /^AllowedIPs = .+$/gm;
    if (config.match(routes)?.length !== 1)
      throw Error("Missing or ambiguous routes");
    const full = config.replace(routes, "AllowedIPs = " + fullRoutes);
    content = [
      tunnel("local", config, ids.local, identifier + ".local", ssid),
      tunnel("full", full, ids.full, identifier + ".full"),
    ];
  } else
    content = [tunnel(variant, config, ids.payload, identifier + ".vpn", ssid)];
  return {
    filename:
      [
        "portal",
        "wireguard",
        deviceLabel(d.name, d.type),
        variant,
        ids.profile,
      ].join("-") + ".mobileconfig",
    xml: build({
      PayloadVersion: 1,
      PayloadDisplayName:
        (combined ? "WireGuard" : "WireGuard " + variant) + " · " + d.name,
      PayloadType: "Configuration",
      PayloadUUID: ids.profile,
      PayloadIdentifier: identifier,
      PayloadContent: content,
    }),
  };
}

// Public profile identities are independent of device, owner and key identifiers.
export function newAppleProfiles() {
  const pair = () => ({ profile: randomUUID(), payload: randomUUID() });
  return { local: pair(), full: pair() };
}
