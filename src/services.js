import { managed } from "./wgportal.js";
import { policy, profile as wireGuardProfile } from "./wireguard.js";
import { build } from "plist";
import { readFileSync } from "node:fs";
import { createSecureContext } from "node:tls";

export const kinds = ["wg", "dns", "tls"];
export function check(value) {
  if (!value) throw Error("Invalid service response");
  return value;
}
export function origin(value) {
  const url = new URL(value);
  check(url.protocol === "https:" && url.origin === value);
  return value;
}
export function secret(name) {
  return check(readFileSync("/run/secrets/" + name, "utf8").trim());
}
export function profile(d, doh, allowFailover = false, prefix = "org.example") {
  const id = prefix + ".profile." + d.id;
  const common = {
    PayloadVersion: 1,
    PayloadDisplayName: "AdGuard DNS · " + d.name,
  };
  return build({
    ...common,
    PayloadType: "Configuration",
    PayloadIdentifier: id,
    PayloadUUID: d.id,
    PayloadContent: [
      {
        ...common,
        PayloadType: "com.apple.dnsSettings.managed",
        PayloadIdentifier: id + ".dns",
        PayloadUUID: d.uuid,
        DNSSettings: {
          DNSProtocol: "HTTPS",
          ...(allowFailover ? { AllowFailover: true } : {}),
          ServerURL: origin(doh) + "/dns-query/" + d.tag,
        },
      },
    ],
  });
}
export function identityProfile(d, pfx, env = {}) {
  check(
    Buffer.isBuffer(pfx) &&
      pfx.length &&
      d.tls.profileUUID &&
      d.tls.identityUUID,
  );
  const identifier = (env.PROFILE_PREFIX ?? "org.example") + ".mtls." + d.id;
  return build({
    PayloadVersion: 1,
    PayloadType: "Configuration",
    PayloadIdentifier: identifier,
    PayloadUUID: d.tls.profileUUID,
    PayloadDisplayName: `${env.PROFILE_BRAND ?? "example.org"} – ${d.name} (mTLS)`,
    PayloadContent: [
      {
        PayloadVersion: 1,
        PayloadType: "com.apple.security.pkcs12",
        PayloadIdentifier: identifier + ".identity",
        PayloadUUID: d.tls.identityUUID,
        PayloadDisplayName: `mTLS-Zertifikat – ${d.name}`,
        PayloadCertificateFileName: "portal-mtls.p12",
        PayloadContent: pfx,
      },
    ],
  });
}
export function connect(env = process.env, read = secret, send = fetch) {
  return async function use(kind, d, action, mark) {
    if (kind === "dns") {
      if (action === "revoke") return;
      const xml = profile(
        d,
        env.DOH_URL ?? "https://adguard.example.org",
        action === "failover",
        env.PROFILE_PREFIX,
      );
      return action === "ensure" ? d.tag : xml;
    }
    const wg = kind === "wg";
    if (wg && (d.wg.provider === "wgportal" || env.WG_AUTH === "wgportal"))
      return managed(env, read, d, action, mark);
    if (wg && env.WG_AUTH !== "basic") throw Error("oauth");
    let base, login, settings;
    if (wg && action !== "revoke") {
      check(d.wg.approved === true && !d.wg.blocked);
      try {
        settings = policy(env);
      } catch {
        throw Error("missing");
      }
    }
    try {
      base = origin(env[kind.toUpperCase() + "_URL"]);
      login = JSON.parse(read(kind));
      if (wg)
        check(
          env.WG_AUTH === "basic" &&
            typeof login.user === "string" &&
            login.user &&
            !login.user.includes(":") &&
            typeof login.password === "string" &&
            login.password,
        );
      else
        check(
          typeof login.user === "string" &&
            login.user &&
            typeof login.password === "string" &&
            login.password,
        );
    } catch {
      throw Error("missing");
    }
    let auth = {};
    async function call(path, method = "GET", body) {
      const res = await send(base + path, {
        method,
        headers: {
          ...auth,
          ...(body ? { "Content-Type": "application/json" } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
        redirect: "error",
        signal: AbortSignal.timeout(8000),
      });
      if ([401, 403].includes(res.status)) throw Error("access");
      check(res.ok);
      return res;
    }
    const path = wg ? "/api/client" : "/api/certificates";
    const uid = Number(env.TLS_USER_ID),
      ca = Number(env.TLS_CA_ID);
    if (wg)
      auth = {
        Authorization:
          "Basic " +
          Buffer.from(login.user + ":" + login.password).toString("base64"),
      };
    else {
      if (![uid, ca].every((n) => Number.isSafeInteger(n) && n > 0))
        throw Error("missing");
      const result = await call("/api/auth/login", "POST", {
        email: login.user,
        password: login.password,
      });
      auth = {
        Cookie: check(
          result.headers
            .getSetCookie()
            .map((s) => s.split(";")[0])
            .find((s) => s.startsWith("auth_token=")),
        ),
      };
    }
    try {
      if (!wg) {
        const me = await (await call("/api/auth/me")).json();
        if (me.id !== uid || me.role !== 1 || me.email !== login.user)
          throw Error("access");
      }
      const cn = wg ? (d.wg.name ?? d.tag) : (d.tls.cn ?? d.tag);
      if (!wg && action === "confirm-revoked" && d.tls.deletedEvidence) {
        const evidence = d.tls.deletedEvidence;
        check(
          evidence.previous === d.tls.remote &&
            /^[a-f0-9]{64}$/.test(evidence.crl),
        );
        const inventory = await (await call(path)).json();
        return (
          Array.isArray(inventory) &&
          inventory.every(
            (item) =>
              Number.isSafeInteger(item.id) &&
              typeof item.name?.cn === "string" &&
              item.id !== evidence.previous &&
              item.name.cn !== cn,
          )
        );
      }
      const list = async () => {
        const data = await (await call(path)).json();
        const rows = data.filter((row) => (wg ? row.name : row.name.cn) === cn);
        check(rows.length <= 1);
        const row = rows[0];
        if (!row) return;
        check(Number.isSafeInteger(row.id) && row.id > 0);
        if (wg) {
          check(data.filter((item) => item.id === row.id).length === 1);
          check(d.wg.remote || d.wg.pending);
          if (d.wg.publicKey)
            check(
              row.publicKey === d.wg.publicKey &&
                row.ipv4Address === d.wg.ipv4Address &&
                row.ipv6Address === d.wg.ipv6Address,
            );
        }
        if (!wg)
          check(
            row.user_id === uid &&
              row.ca_id === ca &&
              row.certificate_type === 0,
          );
        if (d[kind].remote) check(d[kind].remote === row.id);
        return row;
      };
      let row = await list();
      if (action === "confirm-revoked") {
        return (
          !wg &&
          !!row &&
          row.id === d.tls.remote &&
          Number.isSafeInteger(row.revoked_at) &&
          row.revoked_at > 0
        );
      }
      if (action === "revoke") {
        if (!row) {
          check(!d[kind].pending && !d[kind].remote);
          return;
        }
        if (wg && row.enabled === true)
          await call(path + "/" + row.id + "/disable", "POST");
        if (!wg && !row.revoked_at)
          await call(path + "/" + row.id + "/revoke", "POST");
        const after = await list();
        check(wg ? after?.enabled === false : after?.revoked_at);
        return;
      }
      if (!row && action === "ensure") {
        check(!d[kind].pending && !d[kind].remote);
        mark();
        const response = await (
          await call(
            path,
            "POST",
            wg
              ? { name: cn, expiresAt: null }
              : {
                  cert_name: { cn },
                  user_id: uid,
                  ca_id: ca,
                  cert_type: 0,
                  system_generated_password: true,
                  notify_user: false,
                  renew_method: 0,
                },
          )
        ).json();
        const issued = wg ? response.clientId : response.id;
        check(Number.isSafeInteger(issued) && issued > 0);
        mark(issued);
        row = await list();
        check(row?.id === issued);
      }
      check(
        row &&
          (wg
            ? row.enabled === true
            : !row.revoked_at && row.valid_until > Date.now()),
      );
      if (action === "ensure") {
        if (wg) {
          check(
            typeof row.publicKey === "string" &&
              /^[A-Za-z0-9+/]{43}=$/.test(row.publicKey),
          );
          d.wg.publicKey = row.publicKey;
          d.wg.ipv4Address = row.ipv4Address;
          d.wg.ipv6Address = row.ipv6Address;
        }
        return row.id;
      }
      if (wg) {
        check(d.wg.remote === row.id && d.wg.publicKey === row.publicKey);
        const conf = await (
          await call(path + "/" + row.id + "/configuration")
        ).text();
        return wireGuardProfile(conf, row, settings, action);
      }
      const pass = await (await call(path + "/" + row.id + "/password")).json();
      check(typeof pass === "string" && pass.length);
      if (action === "password") return pass;
      const pfx = Buffer.from(
        await (await call(path + "/" + row.id + "/download")).arrayBuffer(),
      );
      createSecureContext({ pfx, passphrase: pass });
      return pfx;
    } finally {
      if (!wg) await call("/api/auth/logout", "POST").catch(() => {});
    }
  };
}
