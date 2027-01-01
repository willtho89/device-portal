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
