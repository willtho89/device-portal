import { generateKeyPairSync } from "node:crypto";
import request from "supertest";
import { DatabaseSync } from "node:sqlite";
import { randomUUID, randomBytes } from "node:crypto";
import { application } from "../src/server.js";
import { connect } from "../src/services.js";

export const site = "https://profile.example.org";
export const fixture = (use = connect({}), options = {}) => {
  const db = new DatabaseSync(":memory:");
  const sessions = new Map(
    ["alice", "bob", "admin"].map((owner) => [
      owner,
      {
        owner,
        admin: owner === "admin",
        csrf: owner,
        until: Date.now() + 60000,
      },
    ]),
  );
  const app = application({ db, sessions, use, env: {}, ...options });
  const post = (path, body = {}, who = "alice") =>
    request(app)
      .post(path)
      .set("Cookie", "__Host-portal=" + who)
      .set("Origin", site)
      .type("form")
      .send({ csrf: who, ...body });
  const get = (who, path = "/") =>
    request(app)
      .get(path)
      .set("Cookie", "__Host-portal=" + who);
  const create = (name = "Alice & <me>", id = randomUUID()) =>
    post("/devices", { name, type: "iPhone", request: id }).expect(303);
  const devices = () =>
    db
      .prepare("SELECT doc FROM devices")
      .all()
      .map((row) => JSON.parse(row.doc));
  return { db, app, post, get, create, devices };
};
const pair = generateKeyPairSync("x25519");
export const base64 = (x) => Buffer.from(x, "base64url").toString("base64");
export const clientKey = base64(pair.publicKey.export({ format: "jwk" }).x);
export const privateValue = base64(pair.privateKey.export({ format: "jwk" }).d);
export const inventory = {
  publicKey: clientKey,
  ipv4Address: "10.5.0.2",
  ipv6Address: "fd10::2",
};
export const network = {
  WG_HOME_CIDRS: "192.168.10.0/24, fd20::/64",
  WG_TUNNEL_DNS: "192.168.10.53, fd20::53",
  WG_ENDPOINT: "vpn.example:51820",
  WG_SERVER_PUBLIC_KEY: randomBytes(32).toString("base64"),
};
export const native = `[Interface]
PrivateKey = ${privateValue}
Address = 10.5.0.2/32, fd10::2/128
MTU = 1420
DNS = 203.0.113.1

[Peer]
PublicKey = ${network.WG_SERVER_PUBLIC_KEY}
PresharedKey = ${randomBytes(32).toString("base64")}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
Endpoint = vpn.example:51820`;
export const grant = (id) => "/admin/devices/" + id + "/wg/grant";
export const homeFile = { mode: "home", format: "file" };
export const config = {
  ...network,
  WG_AUTH: "basic",
  WG_URL: "https://wg.example",
  TLS_URL: "https://tls.example",
  TLS_USER_ID: "2",
  TLS_CA_ID: "5",
};
export const read = () =>
  JSON.stringify({ user: "service", password: randomUUID() });
