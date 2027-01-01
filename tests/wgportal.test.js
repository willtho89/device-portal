import { connect } from "../src/services.js";
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { once } from "node:events";
import { broker, brokerApp } from "../src/broker.js";
import { managed, rpc } from "../src/wgportal.js";
import { fixture, grant, network, homeFile } from "./fixtures.js";

const env = {
  ...network,
  WG_AUTH: "wgportal",
  WGP_USER: "svc",
  WGP_INTERFACE: "wg0",
  WGP_URL: "https://wg.example",
};
const token = randomBytes(32).toString("hex");
function setup() {
  const db = new DatabaseSync(":memory:");
  const keys = {
    "wg-storage": randomBytes(32).toString("base64"),
    "wg-admin": randomUUID(),
  };
  const state = { peers: new Map(), posts: 0, deletes: 0 };
  async function send(url, { method, headers, body, redirect }) {
    assert.equal(redirect, "error");
    assert.ok(
      headers.authorization ===
        "Basic " + Buffer.from("svc:" + keys["wg-admin"]).toString("base64"),
    );
    const base = "https://wg.example/api/v1/peer/";
    assert.ok(url.startsWith(base));
    if (state.down) throw Error();
    const path = url.slice(base.length);
    const n = state.peers.size + 2;
    if (path === "prepare/wg0" && method === "GET")
      return Response.json({
        Mode: "client",
        InterfaceIdentifier: "wg0",
        Endpoint: { Value: network.WG_ENDPOINT },
        EndpointPublicKey: { Value: network.WG_SERVER_PUBLIC_KEY },
        Addresses: [`fd10::${n}/128`, `10.5.0.${n}/32`],
      });
    if (path === "by-interface/wg0" && method === "GET")
      return Response.json([...state.peers.values()]);
    if (path === "new" && method === "POST") {
      state.posts++;
      const p = JSON.parse(body);
      assert.ok(
        p.Identifier === p.PublicKey &&
          p.PrivateKey === "" &&
          !state.peers.has(p.Identifier),
      );
      state.peers.set(p.Identifier, p);
      if (state.lost) throw Error();
      return Response.json(p);
    }
    assert.ok(path.startsWith("by-id/"));
    const key = decodeURIComponent(path.slice(6));
    if (method === "DELETE") {
      state.deletes++;
      if (!state.stuck) state.peers.delete(key);
      if (state.lostDelete) throw Error();
      return new Response(null, { status: 204 });
    }
    assert.equal(method, "GET");
    return state.peers.has(key)
      ? Response.json(state.peers.get(key))
      : Response.json({ Code: 404 }, { status: 404 });
  }
  const restart = () => broker({ db, env, read: (k) => keys[k], send });
  return { state, db, restart, handle: restart() };
}
const message = () => ({
  op: "reserve",
  owner: randomBytes(32).toString("hex"),
  id: randomUUID(),
  name: "wg-" + randomBytes(12).toString("hex"),
  key: null,
});

test("v2.4.0 contract: reserve before POST, serialize allocation, never adopt or delete unrelated peers", async () => {
  const { handle, state, restart } = setup();
  const a = await handle(message()),
    b = await handle(message());
  const ensure = (row) => handle({ ...row, op: "ensure" });
  const [x, y] = await Promise.all([ensure(a), ensure(b), ensure(a)]);
  assert.notEqual(x.ipv4Address, y.ipv4Address);
  assert.equal(state.posts, 2);
  assert.ok(!x.source);
  await assert.rejects(restart()({ ...a, op: "download", owner: b.owner }));
  const revoke = { ...a, op: "revoke" };
  for (const delta of [
    { key: b.key },
    { owner: b.owner },
    { id: b.id },
    { name: b.name },
    { op: "new" },
  ])
    await assert.rejects(handle({ ...revoke, ...delta }));
  const peer = state.peers.get(a.key);
  for (const field of [
    "Identifier",
    "PublicKey",
    "InterfaceIdentifier",
    "UserIdentifier",
    "Notes",
    "DisplayName",
  ]) {
    state.peers.set(a.key, { ...peer, [field]: "foreign" });
    await assert.rejects(handle(revoke));
  }
  assert.equal(state.deletes, 0);
  state.peers.set(a.key, peer);
  state.stuck = true;
  await assert.rejects(handle(revoke));
  await assert.rejects(ensure(a));
  state.stuck = false;
  await restart()(revoke);
  await assert.rejects(ensure(a));
  assert.ok(state.peers.has(b.key));
  assert.equal(state.peers.size, 1);
});

test("authenticated socket, failed creation response, restart, owner profiles and immediate blocking during outage", async (t) => {
  const { state, db, restart } = setup();
  const dir = mkdtempSync(tmpdir() + "/broker-"),
    path = dir + "/ipc";
  const server = brokerApp((m) => restart()(m), token).listen(path);
  t.after(() => {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });
  await once(server, "listening");
  await assert.rejects(rpc(message(), "wrong", path));
  const use = (k, d, a, mark) =>
    k === "wg"
      ? managed(
          env,
          () => token,
          d,
          a,
          mark,
          (m, key) => rpc(m, key, path),
        )
      : d.tag;
  const { create, post, devices } = fixture(use, { env });
  await create();
  const [{ id }] = devices(),
    root = "/devices/" + id + "/";
  await post(grant(id)).expect(403);
  state.lost = true;
  const grantOnce = () => post(grant(id), {}, "admin");
  assert.deepEqual(
    (await Promise.all([grantOnce(), grantOnce()])).map((r) => r.status).sort(),
    [303, 409],
  );
  assert.equal(devices()[0].wg.status, "uncertain");
  state.lost = false;
  await post(root + "retry").expect(303);
  assert.equal(state.posts, 1);
  assert.equal(devices()[0].wg.status, "ready");
  await post(root + "wg", homeFile, "admin").expect(403);
  await post(root + "wg", homeFile, "bob").expect(404);
  for (const mode of ["home", "all"]) {
    const file = await post(root + "wg", { mode, format: "file" }).expect(200);
    const conf = file.body.toString();
    assert.ok(
      conf.includes(
        mode === "home" ? network.WG_HOME_CIDRS : "0.0.0.0/0, ::/0",
      ),
    );
    const stored = JSON.stringify([
      devices(),
      db.prepare("SELECT * FROM bindings").all(),
    ]);
    for (const value of conf.matchAll(/(?:PrivateKey|PresharedKey) = (.+)/g))
      assert.ok(!stored.includes(value[1]));
    await post(root + "wg", { mode, format: "qr" })
      .expect(200)
      .expect("Content-Type", "image/png");
  }
  state.down = true;
  await post(grant(id).replace("grant", "block"), {}, "admin").expect(303);
  await post(root + "wg", homeFile).expect(403);
  assert.notEqual(devices()[0].wg.status, "revoked");
  state.down = false;
  await post(root + "retry").expect(303);
  assert.equal(devices()[0].wg.status, "revoked");
  assert.equal(state.peers.size, 0);
});

test("device retirement removes its own peer and preserves the existing inventory", async () => {
  const { state, handle } = setup();
  const key = randomBytes(32).toString("base64");
  state.peers.set(key, {
    PublicKey: key,
    Identifier: key,
    InterfaceIdentifier: "wg0",
  });
  const { create, post, devices } = fixture(
    (k, d, a, m) =>
      k === "wg" ? managed(env, () => token, d, a, m, handle) : d.tag,
    { env },
  );
  await create();
  const [{ id }] = devices();
  await post(grant(id), {}, "admin").expect(303);
  assert.equal(state.peers.size, 2);
  await post("/devices/" + id + "/revoke").expect(303);
  assert.deepEqual([...state.peers.keys()], [key]);
  assert.equal(devices()[0].wg.status, "revoked");
  await post("/devices/" + id + "/delete", {
    confirm: devices()[0].name,
    permanent: "yes",
  }).expect(303);
  assert.equal(devices().length, 0);
  assert.deepEqual([...state.peers.keys()], [key]);
});

test("revocation wins over a delayed owner download", async () => {
  const { handle } = setup();
  const started = Promise.withResolvers(),
    release = Promise.withResolvers();
  const { create, post, devices } = fixture(
    (k, d, a, m) =>
      k === "wg"
        ? managed(
            env,
            () => token,
            d,
            a,
            m,
            async (msg) => {
              const row = await handle(msg);
              if (msg.op === "download") {
                started.resolve();
                await release.promise;
              }
              return row;
            },
          )
        : d.tag,
    { env },
  );
  await create();
  const [{ id }] = devices();
  await post(grant(id), {}, "admin").expect(303);
  const pending = post("/devices/" + id + "/wg", homeFile).then(
    (r) => r.status,
  );
  await started.promise;
  await post(grant(id).replace("grant", "block"), {}, "admin").expect(303);
  release.resolve();
  assert.equal(await pending, 403);
  assert.equal(devices()[0].wg.status, "revoked");
});

test("lost DELETE response requires a fresh absence check after restart", async () => {
  const { handle, state, restart } = setup();
  const row = await handle(message());
  await handle({ ...row, op: "ensure" });
  state.lostDelete = true;
  const revoke = { ...row, op: "revoke" };
  await assert.rejects(handle(revoke));
  assert.equal(state.peers.size, 0);
  state.down = true;
  await assert.rejects(restart()(revoke));
  state.down = false;
  assert.equal((await restart()(revoke)).removed, true);
  assert.equal(state.deletes, 1);
  await assert.rejects(handle({ ...row, op: "download" }));
});

import { execFileSync } from "node:child_process";
import { parse } from "plist";
import request from "supertest";
import { profileSigner } from "../src/signing.js";

test("Apple forms fetch signed owner profiles through the authenticated broker socket without recreating the peer", async (t) => {
  const { state, handle } = setup();
  const dir = mkdtempSync(tmpdir() + "/apple-wg-"),
    path = dir + "/ipc";
  const server = brokerApp(handle, token).listen(path);
  t.after(() => {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });
  await once(server, "listening");
  execFileSync(
    "openssl",
    [
      "req",
      "-new",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-noenc",
      "-days",
      "1",
      "-subj",
      "/CN=Synthetic",
      "-addext",
      "basicConstraints=critical,CA:FALSE",
      "-addext",
      "keyUsage=critical,digitalSignature",
      "-addext",
      "extendedKeyUsage=codeSigning",
      "-keyout",
      dir + "/signer.key",
      "-out",
      dir + "/signer.pem",
    ],
    { stdio: "ignore" },
  );
  const use = (k, d, a, mark) =>
    k === "wg"
      ? managed(
          env,
          () => token,
          d,
          a,
          mark,
          (msg, auth) => rpc(msg, auth, path),
        )
      : k === "dns"
        ? connect({})(k, d, a)
        : a === "ensure"
          ? 1
          : Buffer.from("synthetic-pfx");
  const { app, create, post, devices, get } = fixture(use, {
    env: { ...env, PROFILE_SIGNING: "self-signed" },
    signProfile: profileSigner("self-signed", dir),
  });
  await create("Test iPhone");
  const [{ id }] = devices(),
    url = "/devices/" + id + "/wg";
  await post(grant(id), {}, "admin").expect(303);
  const html = (await get("alice")).text;
  const forms = [
    ...html.matchAll(/<form method="post" action="([^"]+)">([^]*?)<\/form>/g),
  ].filter((m) => m[1] === url && m[2].includes('value="mobileconfig"'));
  assert.equal(forms.length, 3);
  const originals = new Map();
  let previous;
  const modes = [];
  for (const [, route, fields] of [
    forms[1],
    forms[2],
    forms[0],
    forms[0],
    forms[1],
    forms[2],
  ]) {
    const body = Object.fromEntries(
      [...fields.matchAll(/name="([^"]+)" value="([^"]+)"/g)].map((m) =>
        m.slice(1),
      ),
    );
    modes.push(body.mode);
    await request(app).post(route).type("form").send(body).expect(401);
    await post(route, { ...body, csrf: "invalid" }).expect(403);
    await post(route, body).set("Origin", "null").expect(403);
    await post(route, { ...body, csrf: "admin" }, "admin").expect(403);
    await post(route, { ...body, csrf: "bob" }, "bob").expect(404);
    const res = await post(route, body)
      .buffer(true)
      .parse((r, done) => {
        const chunks = [];
        r.on("data", (b) => chunks.push(b));
        r.on("end", () => done(null, Buffer.concat(chunks)));
      })
      .expect(200)
      .expect("Cache-Control", "private, no-store")
      .expect("Content-Type", "application/x-apple-aspen-config");
    const xml = execFileSync(
      "openssl",
      [
        "cms",
        "-verify",
        "-binary",
        "-inform",
        "DER",
        "-purpose",
        "any",
        "-CAfile",
        dir + "/signer.pem",
        "-no-CApath",
        "-no-CAstore",
      ],
      { input: res.body, stdio: ["pipe", "pipe", "ignore"] },
    );
    const doc = parse(xml.toString()),
      vpn = doc.PayloadContent[0];
    assert.equal(
      res.headers["content-disposition"],
      'attachment; filename="portal-wireguard-Test-iPhone-' +
        body.mode +
        "-" +
        doc.PayloadUUID +
        '.mobileconfig"',
    );
    if (body.mode === "combined") {
      assert.equal(doc.PayloadDisplayName, "WireGuard · Test iPhone");
      assert.equal(doc.PayloadContent.length, 2);
      const uuids = new Set(),
        identifiers = new Set();
      for (const root of [...originals.values(), doc]) {
        for (const entry of [root, ...root.PayloadContent]) {
          uuids.add(entry.PayloadUUID);
          identifiers.add(entry.PayloadIdentifier);
        }
      }
      assert.equal(uuids.size, 7);
      assert.equal(identifiers.size, 7);
      for (const [index, mode] of ["local", "full"].entries()) {
        const entry = doc.PayloadContent[index],
          single = originals.get(mode).PayloadContent[0];
        assert.ok(
          entry.VendorConfig.WgQuickConfig ===
            single.VendorConfig.WgQuickConfig,
        );
        assert.deepEqual(entry.VPN, single.VPN);
        assert.equal(entry.UserDefinedName, mode);
        assert.equal(entry.PayloadDisplayName, mode);
        assert.equal(entry.PayloadType, "com.apple.vpn.managed");
        assert.equal(entry.VPNSubType, "com.wireguard.ios");
      }
      if (previous) assert.ok(JSON.stringify(previous) === JSON.stringify(doc));
      previous = doc;
      continue;
    }
    if (originals.has(body.mode))
      assert.ok(
        JSON.stringify(originals.get(body.mode)) === JSON.stringify(doc),
      );
    originals.set(body.mode, doc);
    assert.equal(
      doc.PayloadDisplayName,
      "WireGuard " + body.mode + " · Test iPhone",
    );
    assert.equal(vpn.PayloadDisplayName, body.mode);
    assert.equal(vpn.UserDefinedName, body.mode);
    const expected = await use(
      "wg",
      devices()[0],
      body.mode === "local" ? "home" : "all",
    );
    assert.ok(vpn.VendorConfig.WgQuickConfig === expected);
    assert.equal(vpn.VPN.OnDemandEnabled, body.mode === "local" ? 1 : 0);
    if (body.mode === "local")
      assert.deepEqual(vpn.VPN.OnDemandRules[0], {
        Action: "Disconnect",
        InterfaceTypeMatch: "WiFi",
        SSIDMatch: ["HomeWiFi"],
      });
    else assert.equal(vpn.VPN.OnDemandRules, undefined);
  }
  assert.deepEqual(modes, [
    "local",
    "full",
    "combined",
    "combined",
    "local",
    "full",
  ]);
  const complete = "/devices/" + id + "/complete";
  const originalKey = devices()[0].wg.publicKey;
  for (let i = 0; i < 2; i++)
    await post(complete)
      .expect(200)
      .expect("Content-Type", "application/x-apple-aspen-config");
  assert.equal(devices()[0].wg.publicKey, originalKey);
  assert.ok(
    !Object.values(devices()[0].completeProfile).some((uuid) =>
      Object.values(devices()[0].wg.appleProfiles).some((ids) =>
        Object.values(ids).includes(uuid),
      ),
    ),
  );
  assert.equal(state.posts, 1);
  assert.equal(state.peers.size, 1);
  state.down = true;
  await post(complete).expect(503);
  await post(url, { mode: "combined", format: "mobileconfig" }).expect(502);
  await post(url, { mode: "local", format: "mobileconfig" }).expect(502);
  await post(grant(id).replace("grant", "block"), {}, "admin").expect(303);
  await post(complete).expect(403);
  await post(url, { mode: "full", format: "mobileconfig" }).expect(403);
  await post(url, { mode: "combined", format: "mobileconfig" }).expect(403);
});

test("a lost peer creation response requires broker retirement before deletion", async () => {
  const { state, handle, db } = setup();
  const { create, post, devices } = fixture(
    (k, d, a, m) =>
      k === "wg" ? managed(env, () => token, d, a, m, handle) : d.tag,
    { env },
  );
  await create("Phone");
  const [{ id }] = devices(),
    root = "/devices/" + id + "/";
  state.lost = true;
  await post(grant(id), {}, "admin").expect(303);
  assert.equal(state.peers.size, 1);
  assert.ok(!devices()[0].wg.remote);
  state.down = true;
  await post(root + "revoke").expect(303);
  const erase = () =>
    post(root + "delete", { confirm: "Phone", permanent: "yes" });
  await erase().expect(409);
  state.down = false;
  await post(root + "retry").expect(303);
  assert.equal(state.peers.size, 0);
  const binding = JSON.parse(
    db.prepare("SELECT doc FROM bindings WHERE id=?").get(id).doc,
  );
  assert.equal(binding.phase, "retired");
  assert.equal(binding.wg.envelope, undefined);
  await erase().expect(303);
});
