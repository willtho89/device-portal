import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import request from "supertest";
import { fixture, grant } from "./fixtures.js";

const name = "Mia & <Tablet>";
const body = { confirm: name, permanent: "yes" };
const url = (id) => "/devices/" + id + "/";
test("only the confirmed owner or an administrator can erase retired devices", async () => {
  const { app, db, post, get, create, devices } = fixture(async () => 11);
  const requestId = randomUUID();
  await create(name, requestId);
  await create(name);
  const [first, other] = devices(),
    root = url(first.id),
    remove = root + "delete";
  for (const d of devices())
    await post(
      "/admin/keys",
      { device: d.id, scope: "read", days: "1" },
      "admin",
    ).expect(200);
  await post(remove, body)
    .expect(409)
    .expect(/Widerrufe zuerst/);
  assert.equal(devices()[0].revoking, false);
  assert.ok(!(await get("alice")).text.includes('action="' + remove + '"'));
  await post(root + "revoke").expect(303);
  const page = (await get("alice")).text;
  assert.ok(
    page.includes('action="' + remove + '"') &&
      page.includes("Mia &amp; &lt;Tablet&gt;") &&
      page.includes("Installierte Profile bleiben"),
  );
  assert.ok(
    (await get("admin", "/admin")).text.includes(
      'action="/admin' + remove + '"',
    ),
  );
  await request(app).post(remove).expect(401);
  await post(remove, body, "bob").expect(404);
  await post(remove, body, "admin").expect(404);
  await post("/admin" + remove, body).expect(403);
  await post(remove, { ...body, csrf: "invalid" }).expect(403);
  await post(remove, body).set("Origin", "null").expect(403);
  for (const bad of [
    {},
    { confirm: name },
    { ...body, confirm: "wrong" },
    { ...body, permanent: "no" },
  ])
    await post(remove, bad).expect(400);
  await post(remove, body).expect(303).expect("Location", "/");
  await post(remove, body).expect(404);
  await post(root + "retry").expect(404);
  assert.deepEqual(devices(), [other]);
  assert.deepEqual(
    db
      .prepare("SELECT device FROM keys")
      .all()
      .map((row) => row.device),
    [other.id],
  );
  const audit = db
    .prepare("SELECT * FROM audit WHERE event='device.deleted'")
    .all();
  assert.equal(audit.length, 1);
  assert.equal(audit[0].target, first.id);
  assert.ok(!JSON.stringify(audit).includes(name));
  await create(name, requestId);
  assert.equal(devices().length, 1);
  await create(name);
  assert.notEqual(devices()[1].id, first.id);
  assert.notEqual(devices()[1].tag, first.tag);
  await post(url(other.id) + "revoke", {}, "admin").expect(303);
  await post("/admin" + url(other.id) + "delete", body, "admin")
    .expect(303)
    .expect("Location", "/admin");
  assert.equal(devices().length, 1);
});
test("failed revocation and concurrent requests retain the record until retry", async () => {
  const entered = Promise.withResolvers(),
    release = Promise.withResolvers();
  let fail = true;
  const { create, post, devices } = fixture(async (k, d, a) => {
    if (a === "revoke" && k === "tls" && fail) {
      entered.resolve();
      await release.promise;
      throw Error("down");
    }
    return 3;
  });
  await create(name);
  const root = url(devices()[0].id);
  await post(grant(devices()[0].id), {}, "admin").expect(303);
  const revocation = post(root + "revoke").then((r) => r.status);
  await entered.promise;
  await post(root + "delete", body)
    .expect(409)
    .expect(/Vorgang läuft/);
  release.resolve();
  assert.equal(await revocation, 303);
  await post(root + "delete", body)
    .expect(409)
    .expect(/mTLS/);
  fail = false;
  await post(root + "retry").expect(303);
  const erase = () => post(root + "delete", body).then((r) => r.status);
  assert.deepEqual((await Promise.all([erase(), erase()])).sort(), [303, 404]);
  assert.equal(devices().length, 0);
});
test("legacy records and rollback retain pending evidence and keys", async () => {
  const { db, create, devices, post } = fixture();
  await create(name);
  const root = url(devices()[0].id);
  await post(root + "revoke").expect(303);
  const old = devices()[0];
  delete old.request;
  const set = (d) =>
    db
      .prepare("UPDATE devices SET doc=? WHERE id=?")
      .run(JSON.stringify(d), d.id);
  for (const change of [
    { wg: { ...old.wg, pending: true } },
    { wg: { ...old.wg, manual: true } },
    { dns: { status: "error" } },
    { tls: { ...old.tls, pending: true } },
    { tls: { status: "revoked", deletedEvidence: {} } },
  ]) {
    set({ ...old, ...change });
    await post(root + "delete", body).expect(409);
  }
  set(old);
  db.prepare("INSERT INTO keys(id,device,hash) VALUES('id',?,'example')").run(
    old.id,
  );
  await post(root + "delete", body)
    .expect(409)
    .expect(/API-Schlüssel/);
  db.exec(
    "UPDATE keys SET revoked=1; CREATE TRIGGER stop_delete BEFORE DELETE ON devices BEGIN SELECT RAISE(ABORT,'test'); END",
  );
  await post(root + "delete", body).expect(503);
  assert.equal(devices().length, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM keys").get().n, 1);
  db.exec("DROP TRIGGER stop_delete");
  await post(root + "delete", body).expect(303);
});
const batch = "/devices/delete-retired";
const selection = (html) =>
  html.match(/name="selection" value="([a-f0-9]{64})"/)?.[1];
test("batch is scoped, explicitly confirmed, stale-safe and never retires another device", async () => {
  const { db, get, post, create, devices } = fixture(async (k, d, a) => {
    if (k === "tls" && a === "revoke" && d.name === "Pending")
      throw Error("down");
    return 9;
  });
  for (const n of ["Active", "Pending", "First & <one>", "Second"])
    await create(n);
  for (const owner of ["admin", "bob"])
    await post(
      "/devices",
      { name: owner, type: "iPad", request: randomUUID() },
      owner,
    ).expect(303);
  const [active, pending, one, two, admin, bob] = devices();
  assert.equal(selection((await get("alice")).text), undefined);
  await post(batch, { permanent: "yes", selection: "0".repeat(64) }).expect(
    409,
  );
  for (const item of [pending, one, admin, bob])
    await post(url(item.id) + "revoke", {}, item.owner).expect(303);
  const html = (await get("alice")).text,
    section = html
      .split('<details class="batch revoke">')[1]
      .split("</details>")[0];
  assert.match(section, /Alle widerrufenen Geräte löschen \(1\)/);
  assert.match(section, /First &amp; &lt;one&gt;/);
  assert.doesNotMatch(section, /Pending|Active|bob|Second/);
  const confirmed = { selection: selection(html), permanent: "yes" };
  await post(batch, { selection: confirmed.selection }).expect(400);
  await post(batch, { ...confirmed, csrf: "invalid" }).expect(403);
  await post(batch, confirmed).set("Origin", "null").expect(403);
  await post(batch, { ...confirmed, ids: bob.id }).expect(409);
  await post(batch, { ...confirmed, selection: "0".repeat(64) }).expect(409);
  await post(batch, confirmed, "bob").expect(409);
  await post("/admin" + batch, confirmed).expect(403);
  await post("/admin" + batch, confirmed, "admin").expect(409);
  await post(url(two.id) + "revoke").expect(303);
  await post(batch, confirmed).expect(409);
  assert.equal(devices().length, 6);
  const fresh = {
    ...confirmed,
    selection: selection((await get("alice")).text),
  };
  db.exec(
    "CREATE TRIGGER stop_batch BEFORE DELETE ON devices WHEN OLD.id='" +
      one.id +
      "' BEGIN SELECT RAISE(ABORT,'test'); END",
  );
  await post(batch, fresh).expect(503);
  assert.equal(devices().length, 6);
  assert.equal(
    db
      .prepare("SELECT COUNT(*) AS n FROM audit WHERE event='device.deleted'")
      .get().n,
    0,
  );
  db.exec("DROP TRIGGER stop_batch");
  await post(batch, fresh).expect(303);
  await post(batch, fresh).expect(409);
  assert.deepEqual(
    devices().map((d) => d.id),
    [active.id, pending.id, admin.id, bob.id],
  );
  assert.deepEqual(devices()[0], active);
  assert.equal(devices()[1].tls.status, "error");
  const personal = selection((await get("admin")).text);
  const management = (await get("admin", "/admin")).text;
  assert.match(management, /Alle widerrufenen Geräte löschen \(2\)/);
  await post(
    "/admin" + batch,
    { ...confirmed, selection: personal },
    "admin",
  ).expect(409);
  await post(
    batch,
    { ...confirmed, selection: selection(management) },
    "admin",
  ).expect(409);
  await post(
    "/admin" + batch,
    { ...confirmed, selection: selection(management) },
    "admin",
  )
    .expect(303)
    .expect("Location", "/admin");
  assert.deepEqual(
    devices().map((d) => d.id),
    [active.id, pending.id],
  );
  assert.equal(
    db
      .prepare("SELECT COUNT(*) AS n FROM audit WHERE event='device.deleted'")
      .get().n,
    4,
  );
});
test("batch aborts when one displayed device becomes ineligible", async () => {
  const { db, get, post, create, devices } = fixture();
  await create("Tablet");
  await create("Phone");
  for (const d of devices()) await post(url(d.id) + "revoke").expect(303);
  const selected = selection((await get("alice")).text);
  const d = devices()[0];
  d.wg.pending = true;
  db.prepare("UPDATE devices SET doc=? WHERE id=?").run(
    JSON.stringify(d),
    d.id,
  );
  await post(batch, { selection: selected, permanent: "yes" }).expect(409);
  assert.equal(devices().length, 2);
});
