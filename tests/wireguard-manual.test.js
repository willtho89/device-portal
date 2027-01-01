import { policy, profile as wgProfile } from "../src/wireguard.js";
import test from "node:test";
import assert from "node:assert/strict";
import request from "supertest";
import { randomBytes } from "node:crypto";
import { connect } from "../src/services.js";
import {
  privateValue,
  site,
  fixture,
  clientKey,
  inventory,
  network,
  native,
  grant,
  homeFile,
  read,
} from "./fixtures.js";

test("manual OIDC-only workflow binds one encrypted export, isolates owners and tracks outstanding disable", async () => {
  const env = { ...network, WG_AUTH: "manual" };
  const good = randomBytes(32).toString("base64");
  let vault = good,
    remote = 0;
  const { db, app, post, get, devices, create } = fixture(
    connect(env, read, async () => {
      remote++;
      throw Error();
    }),
    {
      env,
      readSecret: (name) => {
        assert.equal(name, "wg-import-key");
        return vault;
      },
    },
  );
  await create("Phone");
  await create("Tablet");
  const [a, b] = devices();
  for (const d of [a, b]) await post(grant(d.id), {}, "admin").expect(303);
  const [first, second] = devices();
  const admin = (await get("admin", "/admin")).text;
  assert.match(admin, /Peer separat in wg-easy deaktivieren/);
  assert.match(
    (await get("alice")).text,
    /Bis dahin funktionieren bereits installierte VPN-Profile weiter/,
  );
  assert.match(admin, /multipart\/form-data/);
  assert.ok(!(await get("alice")).text.includes(first.wg.name));
  const path = (d) => grant(d.id).replace(/grant$/, "import");
  const upload = (d, options = {}) =>
    request(app)
      .post(path(d))
      .set("Cookie", "__Host-portal=" + (options.user ?? "admin"))
      .set("Origin", options.origin ?? site)
      .field("csrf", options.csrf ?? "admin")
      .field("confirm", options.name ?? d.wg.name)
      .field("checked", "yes")
      .field("publicKey", options.key ?? clientKey)
      .field("ipv4Address", inventory.ipv4Address)
      .field("ipv6Address", inventory.ipv6Address)
      .attach(
        "file",
        Buffer.from(options.content ?? native),
        options.filename ?? d.wg.name + ".conf",
      );
  const root = "/devices/" + a.id + "/";
  await upload(first, { user: "alice", csrf: "alice" }).expect(403);
  await upload(first, { origin: "null" }).expect(403);
  await upload(first, { csrf: "wrong" }).expect(403);
  await upload(first, { filename: second.wg.name + ".conf" }).expect(400);
  await upload(first, { name: second.wg.name }).expect(400);
  await upload(first, { key: network.WG_SERVER_PUBLIC_KEY }).expect(400);
  await upload(first, { content: native + "\n[Peer]" }).expect(400);
  await upload(first).expect(303);
  await upload(first).expect(409);
  await upload(second).expect(400);
  assert.equal(devices()[1].wg.status, "manual-import");
  const stored = devices()[0];
  assert.ok(stored.wg.envelope);
  const log = JSON.stringify([
    devices(),
    db.prepare("SELECT * FROM audit").all(),
    (await get("admin", "/admin")).text,
  ]);
  for (const x of [privateValue, good, native.match(/PresharedKey = (.*)/)[1]])
    assert.ok(!log.includes(x));
  await post(root + "wg", homeFile, "bob").expect(404);
  await post(root + "wg", homeFile, "admin").expect(403);
  for (const mode of ["home", "all"]) {
    const file = await post(root + "wg", { mode, format: "file" })
      .expect(200)
      .expect("Cache-Control", /no-store/);
    assert.ok(
      file.body.toString() === wgProfile(native, inventory, policy(env), mode),
    );
    await post(root + "wg", { mode, format: "qr" }).expect(200);
  }
  vault = randomBytes(32).toString("base64");
  await post(root + "wg", homeFile).expect(502);
  vault = good;
  await post(root + "retry").expect(303);
  await post(root + "wg", homeFile).expect(200);
  const mutate = (d) =>
    db
      .prepare("UPDATE devices SET doc=? WHERE id=?")
      .run(JSON.stringify(d), a.id);
  mutate({ ...stored, owner: "bob" });
  await post(root + "wg", homeFile, "bob").expect(502);
  mutate(stored);
  await post(root + "revoke").expect(303);
  await post(root + "retry").expect(303);
  assert.equal(devices()[0].wg.status, "manual-revoke");
  assert.equal(devices()[0].wg.envelope, undefined);
  assert.match(
    (await get("admin", "/admin")).text,
    /manueller Widerruf in wg-easy ausstehend/,
  );
  await post(root + "wg", homeFile).expect(403);
  await post(root + "delete", { confirm: "Phone", permanent: "yes" })
    .expect(409)
    .expect(/wg-easy/);
  const confirm = grant(a.id).replace(/grant$/, "confirm");
  await post(confirm, { confirm: first.wg.name, disabled: "yes" }).expect(403);
  await post(
    confirm,
    { confirm: second.wg.name, disabled: "yes" },
    "admin",
  ).expect(409);
  await post(
    confirm,
    { confirm: first.wg.name, disabled: "yes" },
    "admin",
  ).expect(303);
  assert.equal(devices()[0].wg.status, "revoked");
  assert.match((await get("admin", "/admin")).text, /Sperre manuell bestätigt/);
  await upload(second).expect(400);
  await post(root + "delete", { confirm: "Phone", permanent: "yes" }).expect(
    303,
  );
  await upload(second).expect(400);
  assert.equal(
    db.prepare("SELECT count(*) AS n FROM retired_peers").get().n,
    4,
  );
  assert.equal(remote, 0);
});
test("deployment routes cover direct AdGuard or router DNS and keep IPv6 in the full tunnel", () => {
  const settings = {
    ...network,
    WG_HOME_CIDRS: "192.168.77.0/24,10.71.0.0/24",
    WG_TUNNEL_DNS: "192.168.77.1",
    WG_ENDPOINT: "vpn.example.org:51820",
    WG_MTU: "1420",
  };
  const conf = native
    .replace("vpn.example", "vpn.example.org")
    .replace("10.5.0.2", "10.71.0.2");
  const row = { ...inventory, ipv4Address: "10.71.0.2" };
  assert.throws(() =>
    wgProfile(conf.replace("1420", "1421"), row, policy(settings), "all"),
  );
  assert.ok(
    wgProfile(conf, row, policy(settings), "home").includes(
      "AllowedIPs = 192.168.77.0/24, 10.71.0.0/24\n",
    ),
  );
  settings.WG_TUNNEL_DNS = "10.71.42.53";
  assert.throws(() => policy(settings));
  settings.WG_HOME_CIDRS += ",10.71.42.53/32";
  for (const mode of ["home", "all"]) {
    const file = wgProfile(conf, row, policy(settings), mode);
    assert.ok(file.includes("MTU = 1420\nDNS = 10.71.42.53\n"));
    assert.ok(
      file.includes(
        mode === "home"
          ? "192.168.77.0/24, 10.71.0.0/24, 10.71.42.53/32"
          : "0.0.0.0/0, ::/0",
      ),
    );
  }
});
test("manual grants fail closed on missing secret and never call wg-easy on pause, block or retry", async () => {
  const env = { ...network, WG_AUTH: "manual" };
  let secret = "",
    calls = 0;
  const { create, devices, post } = fixture(
    async (k) => {
      if (k === "wg") calls++;
      return 1;
    },
    { env, readSecret: () => secret },
  );
  await create();
  const id = devices()[0].id;
  for (secret of ["", Buffer.alloc(32).toString("base64")])
    await post(grant(id), {}, "admin").expect(503);
  secret = randomBytes(32).toString("base64");
  await post(grant(id), {}, "admin").expect(303);
  await post("/admin/services/wg", { mode: "pause" }, "admin").expect(303);
  await post(grant(id).replace(/grant$/, "block"), {}, "admin").expect(303);
  await post("/devices/" + id + "/retry").expect(303);
  assert.equal(devices()[0].wg.status, "manual-revoke");
  assert.equal(devices()[0].revoking, false);
  assert.equal(calls, 0);
});
