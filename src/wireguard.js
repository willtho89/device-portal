import { digest } from "./session.js";
import {
  createPrivateKey,
  createPublicKey,
  createCipheriv,
  createDecipheriv,
  randomBytes,
} from "node:crypto";
import { isIP } from "node:net";
import ipaddr from "ipaddr.js";
import QRCode from "qrcode";

function requireValid(value) {
  if (!value) throw Error("Invalid WireGuard settings");
}
function key(value) {
  requireValid(typeof value === "string" && /^[A-Za-z0-9+/]{43}=$/.test(value));
  const bytes = Buffer.from(value, "base64");
  requireValid(bytes.toString("base64") === value && bytes.some(Boolean));
  return bytes;
}
function address(value) {
  requireValid(isIP(value) && !value.includes("%"));
  return ipaddr.parse(value);
}
function local(value) {
  const ip = address(value);
  requireValid(["private", "uniqueLocal"].includes(ip.range()));
  return ip;
}
export function policy(env) {
  const routes = env.WG_HOME_CIDRS.split(",").map((x) => x.trim());
  requireValid(routes.length <= 24);
  const nets = routes.map((route) => {
    const [host, bits, ...rest] = route.split("/");
    const ip = local(host);
    const family = ip.kind() === "ipv4" ? ipaddr.IPv4 : ipaddr.IPv6;
    requireValid(
      !rest.length &&
        /^(?:[1-9]\d{0,2})$/.test(bits) &&
        Number(bits) <= ip.toByteArray().length * 8,
    );
    requireValid(
      family.networkAddressFromCIDR(route).toString() === ip.toString() &&
        family.broadcastAddressFromCIDR(route).range() === ip.range(),
    );
    return [ip, Number(bits)];
  });
  const dns = env.WG_TUNNEL_DNS.split(",").map((x) => x.trim());
  requireValid(dns.length <= 4);
  for (const entry of dns) {
    const ip = local(entry);
    requireValid(
      nets.some(
        ([net, bits]) => ip.kind() === net.kind() && ip.match(net, bits),
      ),
    );
  }
  const endpoint = env.WG_ENDPOINT;
  const match = /^(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):([1-9]\d{0,4})$/.exec(
    endpoint,
  );
  requireValid(
    match &&
      +match[2] <= 65535 &&
      (match[1].startsWith("[")
        ? isIP(match[1].slice(1, -1)) === 6
        : match[1].length <= 253 &&
          match[1]
            .split(".")
            .every((x) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(x))),
  );
  key(env.WG_SERVER_PUBLIC_KEY);
  const mtu = env.WG_MTU || "";
  requireValid(
    !mtu || (/^\d{4,5}$/.test(mtu) && +mtu >= 1280 && +mtu <= 65535),
  );
  return {
    mtu,
    home: routes.join(", "),
    dns: dns.join(", "),
    endpoint,
    server: env.WG_SERVER_PUBLIC_KEY,
  };
}

export const fullRoutes = "0.0.0.0/0, ::/0";

// Accept only the standard wg-easy v15 client template. Rebuild both variants
// from validated fields, ignoring native DNS and routing defaults.
export function profile(conf, row, settings, mode) {
  requireValid(["home", "all"].includes(mode) && conf.length <= 8192);
  const fields = new Map();
  let section = 0;
  const allowed = [
    [],
    ["PrivateKey", "Address", "MTU", "DNS"],
    [
      "PublicKey",
      "PresharedKey",
      "AllowedIPs",
      "PersistentKeepalive",
      "Endpoint",
    ],
  ];
  for (const raw of conf.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    if (line === "[Interface]" && !section) {
      section = 1;
      continue;
    }
    if (line === "[Peer]" && section === 1) {
      section = 2;
      continue;
    }
    const field = /^([A-Za-z]+)\s*=\s*(.*)$/.exec(line);
    requireValid(
      field && allowed[section].includes(field[1]) && !fields.has(field[1]),
    );
    fields.set(field[1], field[2]);
  }
  const f = Object.fromEntries(fields);
  requireValid(
    section === 2 &&
      fields.has("AllowedIPs") &&
      f.PublicKey === settings.server &&
      f.Endpoint === settings.endpoint,
  );
  const privateKey = createPrivateKey({
    type: "pkcs8",
    format: "der",
    key: Buffer.concat([
      Buffer.from("302e020100300506032b656e04220420", "hex"),
      key(f.PrivateKey),
    ]),
  });
  const pub = createPublicKey(privateKey).export({ format: "jwk" }).x;
  requireValid(key(row.publicKey).toString("base64url") === pub);
  key(f.PresharedKey);
  requireValid(
    typeof row.ipv4Address === "string" && typeof row.ipv6Address === "string",
  );
  const addresses = f.Address.split(",").map((x) => x.trim());
  requireValid(
    isIP(row.ipv4Address) === 4 &&
      isIP(row.ipv6Address) === 6 &&
      addresses.length === 2 &&
      addresses[0] === row.ipv4Address + "/32" &&
      addresses[1] === row.ipv6Address + "/128" &&
      !row.ipv6Address.includes("%"),
  );
  requireValid(
    /^\d{4,5}$/.test(f.MTU) &&
      (!settings.mtu || f.MTU === settings.mtu) &&
      +f.MTU >= 1280 &&
      +f.MTU <= 65535 &&
      /^\d{1,5}$/.test(f.PersistentKeepalive) &&
      +f.PersistentKeepalive <= 65535,
  );
  return `[Interface]
PrivateKey = ${f.PrivateKey}
Address = ${f.Address}
MTU = ${f.MTU}
DNS = ${settings.dns}

[Peer]
PublicKey = ${f.PublicKey}
PresharedKey = ${f.PresharedKey}
AllowedIPs = ${mode === "home" ? settings.home : fullRoutes}
PersistentKeepalive = ${f.PersistentKeepalive}
Endpoint = ${f.Endpoint}
`;
}
export function tunnelName(id, mode) {
  return (mode === "home" ? "Heim-" : "Alles-") + id.slice(0, 8);
}
export function qr(conf) {
  return QRCode.toBuffer(conf, {
    type: "png",
    errorCorrectionLevel: "M",
    margin: 4,
    scale: 6,
  });
}

// A separate file key protects manual exports. Bind the envelope to both the
// portal owner and the independently checked wg-easy inventory values.

export function importKey(read) {
  return key(read("wg-import-key"));
}
function binding(d) {
  const w = d.wg;
  return Buffer.from(
    JSON.stringify([
      "wg-v1",
      d.id,
      d.owner,
      w.name,
      w.publicKey,
      w.ipv4Address,
      w.ipv6Address,
    ]),
  );
}
export function seal(d, source, env, read) {
  const normalized = profile(source, d.wg, policy(env), "home");
  return encrypt(d, normalized, read);
}
export function encrypt(d, normalized, read) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", importKey(read), iv);
  cipher.setAAD(binding(d));
  const body = Buffer.concat([
    cipher.update(normalized, "utf8"),
    cipher.final(),
  ]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64");
}
export function unseal(d, env, read, mode) {
  requireValid(
    ["manual", "wgportal"].includes(env.WG_AUTH) &&
      d.wg.manual &&
      !d.wg.blocked &&
      d.wg.approved &&
      !d.revoking,
  );
  return profile(decrypt(d, read), d.wg, policy(env), mode);
}
export function decrypt(d, read) {
  const bytes = Buffer.from(d.wg.envelope, "base64");
  const cipher = createDecipheriv(
    "aes-256-gcm",
    importKey(read),
    bytes.subarray(0, 12),
  );
  cipher.setAAD(binding(d));
  cipher.setAuthTag(bytes.subarray(12, 28));
  const source = Buffer.concat([
    cipher.update(bytes.subarray(28)),
    cipher.final(),
  ]).toString("utf8");
  return source;
}
// Preserve the same uniqueness constraints after logical device deletion.
// Only the broker can safely recycle addresses after verified retirement.
export function peerBindings(w) {
  const values = [
    ["key", w.publicKey],
    ["name", w.name],
  ];
  if (w.provider !== "wgportal" || w.status !== "revoked") {
    for (const ip of [w.ipv4Address, w.ipv6Address])
      if (ip) values.push(["ip", address(ip).toString()]);
  }
  return values
    .filter(([, value]) => value)
    .map(([field, value]) =>
      digest(JSON.stringify(["wireguard", field, value])),
    );
}
export function uniquePeer(db, d) {
  const retired = db.prepare("SELECT 1 FROM retired_peers WHERE hash=?");
  for (const hash of peerBindings(d.wg)) requireValid(!retired.get(hash));
  const w = d.wg;
  const rows = db
    .prepare("SELECT json_extract(doc,'$.wg') AS peer FROM devices WHERE id<>?")
    .all(d.id);
  for (const item of rows) {
    const other = JSON.parse(item.peer);
    requireValid(
      other.publicKey !== w.publicKey && (!w.name || other.name !== w.name),
    );
    // Legacy records lack a key binding until explicitly reconciled.
    if (w.manual && (other.remote || other.pending))
      requireValid(other.publicKey);
    if (other.provider === "wgportal" && other.status === "revoked") continue;
    if (other.ipv4Address) requireValid(other.ipv4Address !== w.ipv4Address);
    if (other.ipv6Address)
      requireValid(
        address(other.ipv6Address).toString() !==
          address(w.ipv6Address).toString(),
      );
  }
}
