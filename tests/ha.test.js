import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { createHash, randomUUID } from "node:crypto";
import {
  mkdtempSync,
  readFileSync,
  writeFileSync,
  mkdirSync,
  rmSync,
  readlinkSync,
  renameSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import request from "supertest";
import { application } from "../src/server.js";
import { haVault } from "../src/ha-vault.js";

const env = {
  HA_ENABLED: "true",
  HA_VAULT_URL: "https://ha-vault.example",
  HA_VAULT_USER_ID: "42",
  TLS_URL: "https://portal-vault.example",
};
const site = "https://profile.example.org";
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "ha-portal-"));
  const directory = join(dir, "export"),
    ackFile = join(dir, "applied.json");
  mkdirSync(directory);
  const db = new DatabaseSync(join(dir, "portal.db"));
  t.after(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const cas = [],
    leaves = [],
    files = new Map();
  const behavior = {};
  // A pipe gives OpenSSL a readable /dev/stdin for keys without key files.
  const roots = new Map();
  const openssl = (input, ...args) =>
    execFileSync("sh", ["-c", 'cat | openssl "$@"', "sh", ...args], {
      cwd: dir,
      input,
      stdio: ["pipe", "pipe", "ignore"],
      env: { PATH: process.env.PATH, TEST_PASS: "synthetic-pass" },
    });
  const gen = [
    "req",
    "-new",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
  ];
  const send = async (url, o) => {
    assert.equal(new URL(url).origin, env.HA_VAULT_URL);
    assert.equal(o.redirect, "error");
    const path = new URL(url).pathname.slice(5);
    const body = o.body && JSON.parse(o.body);
    if (behavior.outage) return new Response(null, { status: 503 });
    if (path === "auth/login")
      return new Response(null, {
        headers: { "Set-Cookie": "auth_token=fixture; Secure" },
      });
    assert.equal(o.headers.Cookie, "auth_token=fixture");
    if (path === "auth/me")
      return Response.json({ email: "svc", id: 42, role: 1 });
    if (path === "auth/logout") return new Response(null);
    if (path === "certificates/ca" && !body) return Response.json(cas);
    if (path === "certificates/ca") {
      assert.equal(body.parent_id, null);
      assert.equal(body.ca_type, 0);
      const id = cas.length + 1;
      roots.set(
        id,
        openssl(
          undefined,
          ...gen,
          "-x509",
          "-subj",
          "/CN=" + body.ca_name.cn,
          "-keyout",
          "-",
          "-out",
          id + ".pem",
          "-addext",
          "basicConstraints=critical,CA:TRUE",
          "-addext",
          "keyUsage=critical,keyCertSign,cRLSign",
        ),
      );
      cas.push({
        id,
        name: body.ca_name,
        ca_type: 0,
        parent_id: null,
        predecessor_id: null,
        revoked_at: null,
        valid_until: Date.now() + 86400000,
      });
      if (behavior.loseCA) throw Error("lost CA response");
      return Response.json(id);
    }
    if (path.startsWith("certificates/ca/"))
      return new Response(readFileSync(join(dir, path.split("/")[2] + ".pem")));
    if (path === "certificates" && !body) return Response.json(leaves);
    if (path === "certificates") {
      assert.equal(body.cert_type, 0);
      assert.equal(body.renew_method, 0);
      assert.equal(body.system_generated_password, true);
      const ca = body.ca_id,
        id = leaves.length + 1;
      const clientKey = openssl(
        undefined,
        ...gen,
        "-subj",
        "/CN=" + body.cert_name.cn,
        "-keyout",
        "-",
        "-out",
        id + ".csr",
      );
      writeFileSync(
        join(dir, id + ".ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=" +
          (behavior.badEKU ? "serverAuth" : "clientAuth"),
      );
      openssl(
        roots.get(ca),
        "x509",
        "-req",
        "-in",
        id + ".csr",
        "-CA",
        ca + ".pem",
        "-CAkey",
        "/dev/stdin",
        "-out",
        id + ".crt",
        "-extfile",
        id + ".ext",
      );
      files.set(
        id,
        openssl(
          clientKey,
          "pkcs12",
          "-export",
          "-in",
          id + ".crt",
          "-inkey",
          "/dev/stdin",
          "-certfile",
          ca + ".pem",
          "-passout",
          "env:TEST_PASS",
        ),
      );
      const leaf = {
        id,
        name: body.cert_name,
        user_id: body.user_id,
        ca_id: ca,
        certificate_type: 0,
        valid_until: Date.now() + 86400000,
        revoked_at: null,
      };
      leaves.push(leaf);
      if (behavior.loseLeaf) throw Error("lost leaf response");
      return Response.json(leaf);
    }
    const id = Number(path.split("/")[1]);
    if (path.endsWith("/password")) return Response.json("synthetic-pass");
    if (path.endsWith("/download")) return new Response(files.get(id));
    if (path.endsWith("/revoke")) {
      if (behavior.revokeFailure) return new Response(null, { status: 500 });
      leaves[id - 1].revoked_at = Date.now();
      return new Response(null);
    }
    throw Error("Unexpected route");
  };
  const sessions = new Map(
    ["admin", "alice", "bob"].map((owner) => [
      owner,
      {
        owner,
        admin: owner === "admin",
        csrf: owner,
        until: Date.now() + 120000,
      },
    ]),
  );
  const operate = haVault(
    env,
    () => JSON.stringify({ user: "svc", password: randomUUID() }),
    send,
  );
  const restart = () =>
    application({
      env,
      db,
      sessions,
      use: async () => 1,
      haOptions: {
        directory,
        ackFile,
        operate: async (...args) => {
          if (behavior.gate) await behavior.gate();
          return operate(...args);
        },
      },
    });
  const app = restart();
  const post = (path, body = {}, who = "admin") =>
    request(app)
      .post(path)
      .set("Origin", site)
      .set("Cookie", "__Host-portal=" + who)
      .type("form")
      .send({ csrf: who, ...body });
  const page = async (who) =>
    (
      await request(app)
        .get(who === "admin" ? "/admin" : "/")
        .set("Cookie", "__Host-portal=" + who)
    ).text;
  const device = (id) =>
    JSON.parse(db.prepare("SELECT doc FROM devices WHERE id=?").get(id).doc);
  const create = async (user) => {
    await post(
      "/devices",
      { name: user, type: "iPhone", request: randomUUID() },
      user,
    ).expect(303);
    return db
      .prepare("SELECT id FROM devices ORDER BY rowid DESC LIMIT 1")
      .get().id;
  };
  const manage = (id, a, opts = {}) =>
    post("/admin/ha/" + id + "/" + a, {
      revision: device(id).ha?.revision ?? "new",
      ...opts,
    });
  const snapshot = () => {
    const link = readlinkSync(join(directory, "current"));
    const manifest = JSON.parse(
      readFileSync(join(directory, link, "manifest.json")),
    );
    const pem = readFileSync(join(directory, link, "ca-bundle.pem"), "utf8");
    assert.equal(link, manifest.generation);
    assert.equal(
      createHash("sha256").update(pem).digest("hex"),
      manifest.sha256,
    );
    assert.equal(
      (pem.match(/BEGIN CERTIFICATE/g) || []).length,
      manifest.count,
    );
    assert.doesNotMatch(pem, /PRIVATE|PASSWORD|synthetic/);
    return { manifest, pem };
  };
  const trusted = (id) =>
    spawnSync(
      "openssl",
      [
        "verify",
        "-purpose",
        "sslclient",
        "-CAfile",
        join(directory, "current/ca-bundle.pem"),
        "-no-CApath",
        "-no-CAstore",
        id + ".crt",
      ],
      { cwd: dir },
    ).status === 0;
  return {
    db,
    app,
    dir,
    cas,
    leaves,
    files,
    behavior,
    create,
    device,
    manage,
    page,
    post,
    snapshot,
    trusted,
    restart,
    directory,
    ackFile,
  };
}

test("independent roots, explicit admin grant, owner-only Companion credentials and exact ack", async (t) => {
  const {
    db,
    create,
    manage,
    page,
    post,
    device,
    cas,
    leaves,
    snapshot,
    trusted,
    ackFile,
    files,
  } = fixture(t);
  const a = await create("alice"),
    b = await create("bob"),
    path = "/ha/" + a + "/";
  const before = device(a);
  assert.equal(snapshot().manifest.policy, "deny-all");
  assert.equal(cas.length, 0);
  for (const format of ["p12", "zip"])
    await post(path + format, {}, "alice").expect(403);
  await post("/admin/ha/" + a + "/grant", { revision: "new" }, "alice").expect(
    403,
  );
  await manage(a, "grant", { csrf: "invalid" }).expect(403);
  await manage(a, "grant").set("Origin", "null").expect(403);
  await manage(a, "grant").expect(303);
  await manage(a, "grant", { revision: "new" }).expect(409);
  const first = snapshot();
  assert.equal(first.manifest.count, 1);
  assert.match(await page("alice"), /HA-Abgleich ausstehend/);
  writeFileSync(
    ackFile,
    JSON.stringify({ ...first.manifest, verified: true, sha256: "wrong" }),
  );
  assert.doesNotMatch(await page("alice"), /Aktiv · von HA bestätigt/);
  writeFileSync(ackFile, JSON.stringify({ ...first.manifest, verified: true }));
  assert.match(await page("alice"), /Aktiv · von HA bestätigt/);
  assert.ok(
    (await page("alice")).includes('data-password-url="' + path + 'password"'),
  );
  assert.ok(
    !(await page("admin")).includes('data-password-url="' + path + 'password"'),
  );
  for (const action of ["p12", "zip", "password"]) {
    await post(path + action, {}, "bob").expect(404);
    await post(path + action, {}, "admin").expect(404);
    await post(path + action, { csrf: "wrong" }, "alice").expect(403);
  }
  await post(path + "password", {}, "alice").expect(403);
  const pw = await post(path + "password", {}, "alice")
    .set("X-Portal-Request", "password")
    .expect("Cache-Control", /no-store/)
    .expect(200);
  assert.equal(pw.body.password, "synthetic-pass");
  const file = await post(path + "p12", {}, "alice")
    .buffer(true)
    .parse((r, done) => {
      const bytes = [];
      r.on("data", (b) => bytes.push(b));
      r.on("end", () => done(null, Buffer.concat(bytes)));
    })
    .expect(200)
    .expect("Cache-Control", /no-store/);
  assert.ok(file.body.equals(files.get(1)));
  assert.ok(!JSON.stringify(device(a)).includes("synthetic-pass"));
  assert.ok(
    !JSON.stringify(db.prepare("SELECT * FROM audit").all()).includes(
      "synthetic-pass",
    ),
  );
  await manage(b, "grant").expect(303);
  assert.equal(cas.length, 2);
  assert.equal(leaves.length, 2);
  assert.equal(snapshot().manifest.count, 2);
  assert.ok(trusted(1) && trusted(2));
  assert.doesNotMatch(await page("alice"), /Aktiv · von HA bestätigt/);
  const kept = device(b);
  await manage(a, "block").expect(303);
  assert.equal(snapshot().manifest.count, 1);
  assert.ok(!trusted(1) && trusted(2));
  assert.deepEqual(device(b), kept);
  const { ha, ...unchanged } = device(a);
  assert.ok(ha);
  assert.deepEqual(unchanged, before);
  for (const format of ["p12", "zip"])
    await post(path + format, {}, "alice").expect(403);
  await manage(b, "replace").expect(303);
  assert.ok(!trusted(2) && trusted(3));
  await post("/devices/" + b + "/revoke", {}, "bob").expect(303);
  assert.equal(snapshot().manifest.policy, "deny-all");
  assert.equal(snapshot().pem, "");
  await manage(b, "grant").expect(403);
});
test("lost responses reconcile without duplicate roots or leaves and invalid EKU is denied", async (t) => {
  const { behavior, create, manage, cas, leaves, snapshot } = fixture(t);
  const a = await create("alice");
  behavior.loseCA = true;
  await manage(a, "grant").expect(503);
  assert.equal(snapshot().manifest.count, 0);
  behavior.loseCA = false;
  behavior.loseLeaf = true;
  await manage(a, "retry").expect(503);
  assert.equal(snapshot().manifest.count, 0);
  behavior.loseLeaf = false;
  await manage(a, "retry").expect(303);
  assert.equal(cas.length, 1);
  assert.equal(leaves.length, 1);
  behavior.badEKU = true;
  await manage(await create("bob"), "grant").expect(503);
  assert.equal(snapshot().manifest.count, 1);
});
test("concurrent changes serialize by device and publish the latest union", async (t) => {
  const { behavior, create, manage, snapshot } = fixture(t);
  const a = await create("alice"),
    b = await create("bob");
  const entered = Promise.withResolvers(),
    release = Promise.withResolvers();
  behavior.gate = async () => {
    behavior.gate = null;
    entered.resolve();
    await release.promise;
  };
  const grant = manage(a, "grant")
    .expect(303)
    .then((r) => r);
  await entered.promise;
  await manage(a, "grant").expect(409);
  await manage(b, "grant").expect(303);
  const first = snapshot().manifest;
  release.resolve();
  await grant;
  const last = snapshot().manifest;
  assert.equal(last.count, 2);
  assert.ok(last.version > first.version);
});
test("revoke removes trust before remote failure and failed publication recovers on restart", async (t) => {
  const {
    behavior,
    create,
    manage,
    device,
    snapshot,
    restart,
    directory,
    page,
    post,
  } = fixture(t);
  const a = await create("alice");
  await manage(a, "grant").expect(303);
  behavior.revokeFailure = true;
  await manage(a, "block").expect(503);
  assert.equal(device(a).ha.state, "retiring");
  assert.equal(snapshot().manifest.count, 0);
  behavior.revokeFailure = false;
  await manage(a, "block").expect(303);
  await manage(a, "grant").expect(303);
  const old = snapshot().manifest;
  renameSync(directory, directory + "-lost");
  await manage(a, "block").expect(503);
  assert.equal(device(a).ha.state, "off");
  assert.match(await page("admin"), /CA-Export fehlgeschlagen/);
  renameSync(directory + "-lost", directory);
  restart();
  assert.equal(snapshot().manifest.count, 0);
  assert.ok(snapshot().manifest.version > old.version);
  await post("/admin/ha/export").expect(303);
});

test("revoked HA identity cannot be served or silently reissued and manifest tampering clears active status", async (t) => {
  const { create, manage, leaves, post, snapshot, directory, ackFile, page } =
    fixture(t);
  const id = await create("alice");
  await manage(id, "grant").expect(303);
  const { manifest } = snapshot();
  writeFileSync(ackFile, JSON.stringify({ ...manifest, verified: true }));
  writeFileSync(
    join(directory, manifest.generation, "manifest.json"),
    JSON.stringify({ ...manifest, count: 0, policy: "deny-all" }),
  );
  assert.match(await page("admin"), /CA-Export fehlgeschlagen/);
  await post("/admin/ha/export").expect(303);
  assert.ok(snapshot().manifest.version > manifest.version);
  leaves[0].revoked_at = 123;
  await post("/ha/" + id + "/p12", {}, "alice").expect(503);
  assert.equal(snapshot().manifest.count, 0);
  await manage(id, "retry").expect(503);
  assert.equal(leaves.length, 1);
});
test("shared VaulTLS origin is refused before authentication", async () => {
  let touched = false;
  const vault = haVault({ ...env, HA_VAULT_URL: env.TLS_URL }, () => {
    touched = true;
  });
  await assert.rejects(vault({}, "issue", () => {}));
  assert.equal(touched, false);
});
test("API device revocation withdraws HA trust even when VaulTLS cannot complete revocation", async (t) => {
  const { create, manage, post, app, snapshot, behavior, device } = fixture(t);
  const id = await create("alice");
  await manage(id, "grant").expect(303);
  const result = await post("/admin/keys", {
    scope: "revoke",
    device: id,
    days: "1",
  }).expect(200);
  const bearer = result.text.match(/<code>([\w-]{43})<\/code>/)[1];
  behavior.revokeFailure = true;
  const removal = await request(app)
    .delete("/api/devices/" + id)
    .set("Authorization", "Bearer " + bearer)
    .expect(202);
  assert.equal(snapshot().manifest.count, 0);
  assert.equal(device(id).ha.state, "retiring");
  assert.ok(removal.body.pending.includes("ha-retirement"));
  assert.equal(removal.body.ha.state, "retiring");
  await post("/ha/" + id + "/p12", {}, "alice").expect(403);
  behavior.revokeFailure = false;
  await post("/devices/" + id + "/retry", {}, "alice").expect(303);
  assert.equal(device(id).ha.state, "off");
});

test("unauthorized additional issuance under a device CA quarantines its trust", async (t) => {
  const { create, manage, leaves, post, snapshot } = fixture(t);
  const id = await create("alice");
  await manage(id, "grant").expect(303);
  leaves.push({ ...leaves[0], name: { cn: "extra" }, id: 999 });
  await post("/ha/" + id + "/p12", {}, "alice").expect(503);
  assert.equal(snapshot().manifest.policy, "deny-all");
  await manage(id, "retry").expect(503);
  assert.equal(leaves.length, 2);
});
test("HA overlay isolates consumer acknowledgement and Docker includes all modules", async () => {
  const { parse } = await import("yaml");
  const overlay = parse(readFileSync("compose.ha.yaml", "utf8")).services
    .portal;
  assert.equal(
    overlay.volumes.find((v) => v.target === "/ha-ack").read_only,
    true,
  );
  assert.equal(
    overlay.volumes.find((v) => v.target === "/ha-export").bind
      .create_host_path,
    false,
  );
  for (const name of ["ha.js", "ha-export.js", "ha-vault.js"]) {
    assert.ok(readFileSync("src/" + name, "utf8").length);
    assert.match(readFileSync(".dockerignore", "utf8"), /^!src\/$/m);
    assert.match(readFileSync("Dockerfile", "utf8"), /^COPY src\/ \.\/src\/$/m);
  }
});
test("temporary read failure preserves trust and allows recovery", async (t) => {
  const f = fixture(t),
    id = await f.create("alice");
  await f.manage(id, "grant").expect(303);
  assert.equal(f.snapshot().manifest.count, 1);
  f.behavior.outage = true;
  const before = f.snapshot().manifest;
  await f
    .post("/ha/" + id + "/password", {}, "alice")
    .set("X-Portal-Request", "password")
    .expect(503);
  assert.deepEqual(f.snapshot().manifest, before);
  await f.post("/ha/" + id + "/p12", {}, "alice").expect(503);
  assert.equal(f.snapshot().manifest.count, 1);
  assert.equal(f.device(id).ha.state, "ready");
  f.behavior.outage = false;
  await f.post("/ha/" + id + "/p12", {}, "alice").expect(200);
});
test("pending HA revocation keeps owner retry but invalidates API keys", async (t) => {
  const f = fixture(t),
    id = await f.create("alice");
  await f.manage(id, "grant").expect(303);
  const issue = async (scope) =>
    (await f.post("/admin/keys", { scope, device: id, days: "1" })).text.match(
      /<code>([\w-]{43})<\/code>/,
    )[1];
  const read = await issue("read"),
    revoke = await issue("revoke");
  f.behavior.revokeFailure = true;
  const url = "/api/devices/" + id;
  await request(f.app)
    .delete(url)
    .set("Authorization", "Bearer " + revoke)
    .expect(202);
  assert.equal(f.device(id).ha.state, "retiring");
  await request(f.app)
    .get(url)
    .set("Authorization", "Bearer " + read)
    .expect(401);
  assert.ok((await f.page("alice")).includes("/devices/" + id + "/retry"));
});

test("Companion downloads share authorization and only wrap the encrypted P12", async (t) => {
  const { create, post, manage, files, device, db, page, app } = fixture(t);
  const id = await create("alice"),
    base = "/ha/" + id + "/";
  await manage(id, "grant").expect(303);
  const html = await page("alice");
  assert.ok(
    html.includes('action="' + base + 'p12"') &&
      html.includes('action="' + base + 'zip"'),
  );
  assert.ok(
    html.indexOf("Fragt Safari") < html.indexOf("HA-Zertifikat laden (.p12)") &&
      html.indexOf("HA-Zertifikat laden (.p12)") <
        html.indexOf("Alternativ als ZIP laden"),
  );
  assert.ok(!(await page("admin")).includes('action="' + base + 'zip"'));
  const read = async (format) => {
    const url = base + format;
    await request(app).post(url).expect(401);
    await post(url, {}, "alice").set("Origin", "null").expect(403);
    return post(url, {}, "alice")
      .buffer(true)
      .parse((r, done) => {
        const chunks = [];
        r.on("data", (b) => chunks.push(b));
        r.on("end", () => done(null, Buffer.concat(chunks)));
      })
      .expect(200)
      .expect(
        "Content-Type",
        format === "zip" ? "application/zip" : "application/octet-stream",
      )
      .expect("X-Content-Type-Options", "nosniff")
      .expect("Cache-Control", "private, no-store");
  };
  const file = await read("p12"),
    zip = await read("zip");
  const stem = file.headers["content-disposition"].match(
    /^attachment; filename="(HA-Companion-[0-9a-f]{12})\.p12"$/,
  )[1];
  assert.equal(
    zip.headers["content-disposition"],
    'attachment; filename="' + stem + '.zip"',
  );
  assert.ok(file.body.equals(files.get(1)));
  const archive = zip.body;
  assert.ok(!archive.includes("synthetic-pass"));
  const end = archive.length - 22;
  assert.equal(archive.readUInt32LE(end), 0x06054b50);
  assert.equal(archive.readUInt16LE(end + 10), 1);
  const central = archive.readUInt32LE(end + 16);
  assert.equal(archive.readUInt32LE(central), 0x02014b50);
  const filename = stem + ".p12";
  assert.equal(archive.subarray(central + 46, end).toString(), filename);
  assert.equal(
    archive.subarray(30, 30 + archive.readUInt16LE(26)).toString(),
    filename,
  );
  assert.equal(central, 30 + filename.length + file.body.length);
  const extracted = execFileSync("funzip", [], { input: archive });
  assert.ok(extracted.equals(file.body));
  const verify = (pass) =>
    spawnSync("openssl", ["pkcs12", "-noout", "-passin", "env:TEST_PASS"], {
      input: extracted,
      env: { PATH: process.env.PATH, TEST_PASS: pass },
    }).status;
  assert.equal(verify("synthetic-pass"), 0);
  assert.notEqual(verify(""), 0);
  assert.notEqual(verify("incorrect"), 0);
  const d = device(id);
  for (const change of [
    { expires: Date.now() - 1 },
    { expires: null },
    { state: "failed" },
    { state: "retiring" },
    { state: "off" },
  ]) {
    const updated = { ...d, ha: { ...d.ha, ...change } };
    db.prepare("UPDATE devices SET doc=? WHERE id=?").run(
      JSON.stringify(updated),
      id,
    );
    for (const format of ["p12", "zip"])
      await post(base + format, {}, "alice").expect(403);
  }
});

test("only devices with HA history need verified withdrawal before deletion", async (t) => {
  const { create, manage, post, snapshot, ackFile, behavior, device } =
    fixture(t);
  const id = await create("alice"),
    other = await create("bob");
  const revoke = (id, user) => post("/devices/" + id + "/revoke", {}, user);
  const remove = (id, user) =>
    post(
      "/devices/" + id + "/delete",
      { confirm: user, permanent: "yes" },
      user,
    );
  await manage(id, "grant").expect(303);
  const old = snapshot().manifest;
  await revoke(other, "bob").expect(303);
  await remove(other, "bob").expect(303);
  behavior.revokeFailure = true;
  await revoke(id, "alice").expect(503);
  await remove(id, "alice")
    .expect(409)
    .expect(/VaulTLS/);
  behavior.revokeFailure = false;
  await post("/devices/" + id + "/retry", {}, "alice").expect(303);
  assert.equal(device(id).ha.state, "off");
  await remove(id, "alice")
    .expect(409)
    .expect(/HA-Bestätigung/);
  writeFileSync(ackFile, JSON.stringify({ ...old, verified: true }));
  await remove(id, "alice").expect(409);
  const current = snapshot().manifest;
  assert.equal(current.count, 0);
  writeFileSync(ackFile, JSON.stringify({ ...current, verified: true }));
  await remove(id, "alice").expect(303);
  assert.deepEqual(snapshot().manifest, current);
});
