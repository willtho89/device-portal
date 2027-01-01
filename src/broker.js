import { randomBytes, generateKeyPairSync, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { DatabaseSync } from "node:sqlite";
import { chmodSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import express from "express";
import { check, origin, secret } from "./services.js";
import { seal, unseal, policy, encrypt, decrypt } from "./wireguard.js";
import { socketPath } from "./wgportal.js";

const b64 = (x) => Buffer.from(x, "base64url").toString("base64");
function addresses(peer) {
  const ips = peer.Addresses;
  check(Array.isArray(ips) && ips.length === 2);
  return [4, 6].map((family) => {
    const cidr = ips.find((s) => isIP(s.split("/")[0]) === family);
    const ip = cidr.split("/")[0];
    check(cidr === ip + (family === 4 ? "/32" : "/128") && !ip.includes("%"));
    return ip;
  });
}

export function broker({ db, env, read = secret, send = fetch }) {
  const iface = env.WGP_INTERFACE,
    user = env.WGP_USER;
  check(
    /^[a-zA-Z0-9_-]{1,15}$/.test(iface) && iface && user && !user.includes(":"),
  );
  const base = origin(env.WGP_URL) + "/api/v1/peer/";
  const settings = policy(env);
  const authorization =
    "Basic " +
    Buffer.from(user + ":" + check(read("wg-admin"))).toString("base64");
  const wrap = () => read("wg-storage");
  const api = async (path, method = "GET", data) => {
    const res = await send(base + path, {
      method,
      headers: { authorization, "content-type": "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(5000),
      body: JSON.stringify(data),
    });
    if (method === "DELETE") {
      check(res.status === 204);
      return;
    }
    const result = await res.json();
    if (
      method === "GET" &&
      path.startsWith("by-id/") &&
      res.status === 404 &&
      result.Code === 404
    )
      return null;
    check(res.status === 200 && result);
    return result;
  };
  db.exec(
    "PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS bindings(id TEXT PRIMARY KEY, name TEXT UNIQUE, pub TEXT UNIQUE, doc TEXT NOT NULL)",
  );
  function save(d) {
    db.prepare(
      "INSERT INTO bindings VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET doc=excluded.doc",
    ).run(d.id, d.wg.name, d.wg.publicKey ?? null, JSON.stringify(d));
  }
  async function handle({ op, id, name, key, owner }) {
    check(typeof owner === "string" && /^[a-f0-9]{64}$/.test(owner));
    check(
      typeof id === "string" &&
        /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(
          id,
        ),
    );
    check(typeof name === "string" && /^wg-[a-f0-9]{24}$/.test(name));
    check(["reserve", "ensure", "download", "revoke"].includes(op));
    const reply = { op, id, name, key, owner };
    let d = JSON.parse(
      db.prepare("SELECT doc FROM bindings WHERE id=?").get(id)?.doc ?? "null",
    );
    if (!d) {
      check(key === null && (op === "reserve" || op === "revoke"));
      d = {
        id,
        owner,
        service: user,
        iface,
        base,
        server: settings.server,
        wg: { name, manual: true, approved: true },
        phase: "retired",
      };
      if (op === "reserve") {
        const pair = generateKeyPairSync("x25519").privateKey.export({
          format: "jwk",
        });
        const w = d.wg;
        w.publicKey = b64(pair.x);
        w.envelope = encrypt(d, b64(pair.d), wrap);
        d.phase = "reserved";
      }
      save(d);
    }
    const w = d.wg;
    check(
      d.id === id &&
        w.name === name &&
        d.owner === owner &&
        d.service === user &&
        d.iface === iface &&
        d.base === base &&
        d.server === settings.server,
    );
    if (op === "reserve") {
      check(key === null && d.phase === "reserved");
      return { ...reply, key: w.publicKey };
    }
    check(
      key === w.publicKey ||
        (key === null && ["reserved", "retired"].includes(d.phase)),
    );
    check(
      key === null ||
        (typeof key === "string" && /^[A-Za-z0-9+/]{43}=$/.test(key)),
    );
    const path = "by-id/" + encodeURIComponent(w.publicKey);
    function bound(p) {
      check(
        p.Identifier === w.publicKey &&
          p.PublicKey === w.publicKey &&
          p.InterfaceIdentifier === iface &&
          p.UserIdentifier === user &&
          p.DisplayName === name &&
          p.Notes === "device-portal:" + id,
      );
    }
    const list = async () => {
      const rows = await api("by-interface/" + iface);
      check(
        Array.isArray(rows) &&
          rows.every(
            (p) =>
              p.InterfaceIdentifier === iface &&
              p.Identifier &&
              p.Identifier === p.PublicKey &&
              p.Identifier !== w.publicKey &&
              p.DisplayName !== name,
          ),
      );
      return rows;
    };
    if (op === "revoke") {
      if (!["reserved", "retired"].includes(d.phase)) {
        const peer = await api(path);
        if (peer) {
          bound(peer);
          d.phase = "deleting";
          save(d);
          await api(path, "DELETE");
          check((await api(path)) === null);
        } else check(d.phase === "deleting");
        await list();
      }
      delete w.envelope;
      d.phase = "retired";
      save(d);
      return { ...reply, removed: true };
    }
    check(["reserved", "creating", "active"].includes(d.phase));
    if (d.phase === "reserved") {
      check(op === "ensure");
      const privateKey = decrypt(d, wrap);
      const prepared = await api("prepare/" + iface);
      check(
        prepared.InterfaceIdentifier === iface &&
          prepared.EndpointPublicKey.Value === settings.server &&
          prepared.Endpoint.Value === settings.endpoint &&
          prepared.Mode === "client",
      );
      [w.ipv4Address, w.ipv6Address] = addresses(prepared);
      const source = `[Interface]
PrivateKey = ${privateKey}
Address = ${w.ipv4Address}/32, ${w.ipv6Address}/128
MTU = ${settings.mtu || 1420}
[Peer]
PublicKey = ${settings.server}
PresharedKey = ${randomBytes(32).toString("base64")}
AllowedIPs = ${settings.home}
PersistentKeepalive = 25
Endpoint = ${settings.endpoint}`;
      w.envelope = seal(d, source, env, wrap);
    }
    const source = unseal(d, { ...env, WG_AUTH: "manual" }, wrap, "home");
    const psk = source.match(/^PresharedKey = (.+)$/m)[1];
    let peer = await api(path);
    if (d.phase === "reserved") check(!peer);
    if (!peer) {
      check(op === "ensure" && d.phase !== "active");
      const rows = await list();
      check(
        !rows.some((p) =>
          p.Addresses?.some((a) =>
            [w.ipv4Address, w.ipv6Address].includes(a.split("/")[0]),
          ),
        ),
      );
      d.phase = "creating";
      save(d);
      const created = await api("new", "POST", {
        Identifier: w.publicKey,
        PublicKey: w.publicKey,
        PrivateKey: "",
        PresharedKey: psk,
        DisplayName: name,
        Notes: "device-portal:" + id,
        InterfaceIdentifier: iface,
        UserIdentifier: user,
        Mode: "client",
        Disabled: false,
        Addresses: [w.ipv4Address + "/32", w.ipv6Address + "/128"],
        Endpoint: { Value: settings.endpoint },
        EndpointPublicKey: { Value: settings.server },
        AllowedIPs: { Value: settings.home.split(", ") },
        PersistentKeepalive: { Value: 25 },
      });
      bound(created);
      peer = await api(path);
    }
    bound(peer);
    const [ipv4Address, ipv6Address] = addresses(peer);
    check(
      peer.Disabled === false &&
        !peer.ExpiresAt &&
        !peer.PrivateKey &&
        peer.PresharedKey === psk &&
        peer.EndpointPublicKey.Value === settings.server &&
        peer.Endpoint.Value === settings.endpoint &&
        ipv4Address === w.ipv4Address &&
        ipv6Address === w.ipv6Address,
    );
    d.phase = "active";
    save(d);
    return {
      ...reply,
      ipv4Address,
      ipv6Address,
      server: settings.server,
      endpoint: settings.endpoint,
      ...(op === "download" ? { source } : {}),
    };
  }
  // Serialize address selection and all writes within the single broker process.
  let tail = Promise.resolve();
  return (message) => {
    const result = tail.then(() => handle(message));
    tail = result.catch(() => {});
    return result;
  };
}

export function brokerApp(handle, token) {
  check(/^[a-f0-9]{64}$/.test(token));
  const app = express();
  app.post(
    "/peer",
    (req, res, next) => {
      const actual = Buffer.from(req.get("Authorization") || "");
      const expected = Buffer.from("Bearer " + token);
      if (
        actual.length !== expected.length ||
        !timingSafeEqual(actual, expected)
      )
        return res.sendStatus(403);
      next();
    },
    express.json({ limit: 512 }),
    async (req, res) => {
      res.set("Cache-Control", "no-store").json(await handle(req.body));
    },
  );
  app.use((_error, _req, res, _next) => {
    if (res.headersSent) return _next(_error);
    res.sendStatus(503);
  });
  return app;
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.umask(0o077);
  const app = brokerApp(
    broker({ db: new DatabaseSync("/data/broker.db"), env: process.env }),
    secret("wg-broker"),
  );
  rmSync(socketPath, { force: true });
  app.listen(socketPath, () => chmodSync(socketPath, 0o600));
}
