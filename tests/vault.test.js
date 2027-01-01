import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { parse } from "plist";
import { connect } from "../src/services.js";
import { reconcile } from "../scripts/reconcile.js";
import { fixture, config, read } from "./fixtures.js";

test("VaulTLS v1.5 cookie, scoped issuance, PKCS#12, failure and retry", async () => {
  const pass = randomBytes(20).toString("hex");
  const pem = execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-subj",
      "/CN=test",
      "-keyout",
      "-",
      "-out",
      "-",
    ],
    { stdio: ["pipe", "pipe", "ignore"] },
  );
  const pfx = execFileSync(
    "openssl",
    ["pkcs12", "-export", "-passout", "env:TEST_PASS"],
    { input: pem, env: { PATH: process.env.PATH, TEST_PASS: pass } },
  );
  let rows = [],
    logout = 0,
    fail = true;
  const send = async (url, o) => {
    const path = new URL(url).pathname;
    if (path === "/api/auth/login")
      return new Response(null, {
        headers: { "Set-Cookie": "auth_token=mock; HttpOnly; Secure" },
      });
    assert.equal(o.headers.Cookie, "auth_token=mock");
    if (path === "/api/auth/me")
      return Response.json({ id: 2, role: 1, email: "service" });
    if (path === "/api/auth/logout") {
      logout++;
      return new Response(null);
    }
    if (path === "/api/certificates" && o.method === "GET")
      return Response.json(rows);
    if (path === "/api/certificates" && o.method === "POST") {
      const b = JSON.parse(o.body);
      assert.equal(b.system_generated_password, true);
      assert.equal(b.cert_type, 0);
      rows.push({
        id: 8,
        name: b.cert_name,
        valid_until: Date.now() + 60000,
        user_id: b.user_id,
        ca_id: b.ca_id,
        certificate_type: b.cert_type,
        revoked_at: null,
      });
      return Response.json(rows[0]);
    }
    if (path.endsWith("/8/download")) return new Response(pfx);
    if (path.endsWith("/8/password")) return Response.json(pass);
    if (path.endsWith("/8/revoke")) {
      if (fail) return new Response(null, { status: 503 });
      rows[0].revoked_at = Date.now();
      return new Response(null);
    }
    throw Error("unexpected path");
  };
  const { post, devices, create } = fixture(
    connect({ ...config, WG_AUTH: "oauth" }, read, send),
  );
  await create();
  const d = devices()[0],
    root = "/devices/" + d.id + "/";
  assert.equal(d.tls.remote, 8);
  assert.equal(rows[0].name.cn, d.tag);
  const file = await post(root + "tls")
    .buffer(true)
    .parse((res, done) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => done(null, Buffer.concat(chunks)));
    })
    .expect(200);
  assert.deepEqual(file.body ?? file.text, pfx);
  const getProfile = async () =>
    await post(root + "tls-profile")
      .expect(200)
      .expect("Content-Type", /apple/)
      .expect("Cache-Control", /no-store/);
  const wrapped = await getProfile();
  const profile = parse(wrapped.text);
  assert.match(wrapped.text, /<data>/);
  assert.equal(
    profile.PayloadDisplayName,
    "example.org – " + d.name + " (mTLS)",
  );
  assert.equal(profile.PayloadType, "Configuration");
  assert.equal(profile.PayloadContent.length, 1);
  const identity = profile.PayloadContent[0];
  assert.equal(identity.PayloadType, "com.apple.security.pkcs12");
  assert.equal(identity.PayloadDisplayName, "mTLS-Zertifikat – " + d.name);
  assert.deepEqual(Buffer.from(identity.PayloadContent), pfx);
  assert.ok(
    !wrapped.text.includes(pass) &&
      !wrapped.text.includes("<key>Password</key>"),
  );
  assert.equal(
    new Set([d.id, d.uuid, profile.PayloadUUID, identity.PayloadUUID]).size,
    4,
  );
  assert.deepEqual(parse((await getProfile()).text), profile);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].name.cn, d.tag);
  assert.ok(
    (await post(root + "password").set("X-Portal-Request", "password")).body
      .password === pass,
  );
  assert.ok(!JSON.stringify(devices()).includes(pass));
  await post(root + "revoke").expect(303);
  assert.equal(devices()[0].tls.status, "error");
  await post(root + "tls").expect(403);
  fail = false;
  await post(root + "retry").expect(303);
  assert.equal(devices()[0].tls.status, "revoked");
  assert.equal(logout, 7);
});

test("VaulTLS denies wrong service identity before inventory access and logs out", async () => {
  const paths = [];
  const use = connect(config, read, async (url) => {
    paths.push(new URL(url).pathname);
    if (url.endsWith("/login"))
      return new Response(null, {
        headers: { "Set-Cookie": "auth_token=mock; HttpOnly" },
      });
    return Response.json({ id: 99, role: 1, email: "service" });
  });
  await assert.rejects(use("tls", { tls: {} }, "ensure"), /access/);
  assert.deepEqual(paths, [
    "/api/auth/login",
    "/api/auth/me",
    "/api/auth/logout",
  ]);
});

for (const deleted of [false, true])
  test(
    "isolated mTLS replacement after " +
      (deleted
        ? "offline revocation attestation"
        : "confirmed VaulTLS revocation"),
    async () => {
      const rows = [];
      let outage = false,
        loseReply = false,
        creates = 0,
        otherCalls = 0;
      const send = async (url, o) => {
        const path = new URL(url).pathname;
        if (path === "/api/auth/login")
          return new Response(null, {
            headers: { "Set-Cookie": "auth_token=mock; HttpOnly; Secure" },
          });
        if (path === "/api/auth/me")
          return Response.json({ id: 2, role: 1, email: "service" });
        if (path === "/api/auth/logout") return new Response(null);
        if (path === "/api/certificates" && o.method === "GET")
          return outage
            ? new Response(null, { status: 500 })
            : Response.json(rows);
        if (path === "/api/certificates" && o.method === "POST") {
          const b = JSON.parse(o.body);
          const row = {
            id: ++creates,
            name: b.cert_name,
            user_id: b.user_id,
            ca_id: b.ca_id,
            certificate_type: b.cert_type,
            valid_until: Date.now() + 600000,
            revoked_at: null,
          };
          rows.push(row);
          if (loseReply) throw Error("lost");
          return Response.json(row);
        }
        if (path.endsWith("/revoke")) {
          rows.find((row) => row.id === Number(path.split("/")[3])).revoked_at =
            123;
          return new Response(null);
        }
        throw Error("unexpected request");
      };
      const use = connect(config, read, send);
      const { db, create, post, devices } = fixture(async (k, ...args) => {
        if (k === "tls") return use(k, ...args);
        otherCalls++;
        return 7;
      });
      await create();
      await create("Another device");
      const [original, other] = devices();
      const id = original.id;
      const current = () => devices().find((d) => d.id === id);
      const url = "/admin/devices/" + id + "/reissue-tls";
      const replace = (previous = "1", who = "admin") =>
        post(url, { previous }, who);
      const evidence = [
        "--verified-revoked-and-deleted",
        id,
        "1",
        "a".repeat(64),
        "operator",
      ];
      await replace("1", "alice").expect(403);
      await replace("2").expect(409);
      await replace().expect(409);
      outage = true;
      await replace().expect(502);
      outage = false;
      assert.equal(creates, 2);
      const old = rows[0];
      if (deleted) {
        rows.shift();
        await replace().expect(409);
        assert.equal(creates, 2);
        assert.throws(() =>
          reconcile(db, [...evidence.slice(0, 2), "2", ...evidence.slice(3)]),
        );
        assert.throws(() =>
          reconcile(db, [...evidence.slice(0, 3), "", evidence[4]]),
        );
        assert.deepEqual(current(), original);
        reconcile(db, evidence);
        assert.throws(() => reconcile(db, evidence));
        assert.equal(current().tls.status, "removed");
        assert.ok(
          db
            .prepare(
              "SELECT 1 FROM audit WHERE event='tls.revocation.attested'",
            )
            .get(),
        );
        await post("/devices/" + id + "/tls").expect(403);
        await post("/devices/" + id + "/retry").expect(303);
        assert.equal(current().tls.status, "removed");
        assert.equal(creates, 2);
        rows.push(old);
        await replace().expect(409);
        rows.pop();
        outage = true;
        await replace().expect(502);
        outage = false;
      } else old.revoked_at = 123;
      otherCalls = 0;
      loseReply = true;
      await replace().expect(303);
      assert.equal(current().tls.status, "uncertain");
      assert.equal(creates, 3);
      await replace().expect(303);
      const updated = current();
      assert.equal(updated.tls.remote, 3);
      assert.equal(updated.tls.status, "ready");
      assert.notEqual(updated.tls.cn, original.tag);
      assert.equal(updated.tls.cn, rows.at(-1).name.cn);
      assert.deepEqual({ ...updated, tls: original.tls }, original);
      assert.deepEqual(
        devices().find((d) => d.id === other.id),
        other,
      );
      assert.equal(otherCalls, 0);
      await replace().expect(409);
      await replace("3").expect(409);
      assert.equal(creates, 3);
      await post("/devices/" + id + "/revoke").expect(303);
      assert.equal(rows.at(-1).revoked_at, 123);
      await replace("3").expect(409);
      assert.throws(() =>
        reconcile(db, [...evidence.slice(0, 2), "3", ...evidence.slice(3)]),
      );
      assert.equal(creates, 3);
    },
  );
