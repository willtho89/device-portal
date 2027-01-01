import test from "node:test";
import assert from "node:assert/strict";
import request from "supertest";
import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";
import { application } from "../src/server.js";
import { origin } from "../src/services.js";
import { principal } from "../src/auth.js";
import { site, fixture, grant } from "./fixtures.js";

test("issuer, subject and explicit group", () => {
  const env = { OIDC_ISSUER: site, ADMIN_GROUP: "ops" };
  const user = { iss: site, sub: "one", groups: ["ops"] };
  assert.equal(principal(user, env).admin, true);
  assert.equal(principal({ ...user, groups: "ops" }, env).admin, false);
  assert.equal(principal(user, { OIDC_ISSUER: site }).admin, false);
  assert.throws(() => principal({ ...user, iss: site + "/other" }, env));
  assert.throws(() => principal({ ...user, sub: "" }, env));
  assert.throws(() => origin("http://bad.example"));
  assert.throws(() => origin("https://bad.example/path"));
});
test("session, CSRF, origin, admin and callback guards", async () => {
  const { post, app } = fixture();
  await request(app).post("/devices").expect(401);
  await request(app)
    .get("/auth/callback?code=invalid")
    .expect("Referrer-Policy", "no-referrer")
    .expect(403);
  await post("/devices", { csrf: "bad" }).expect(403);
  await post("/devices").set("Origin", "https://bad.example").expect(403);
  await post("/admin/keys").expect(403);
  await post("/admin/services/wg", { mode: "pause" }).expect(403);
  await post("/devices", {
    type: "Mac",
    name: "test",
    request: randomUUID(),
  }).expect(400);
  await post("/logout").expect(303);
  await post("/logout").expect(401);
});

test("device-scoped keys, single display, expiry, audit and revocation", async () => {
  const { app, post, devices, db, create, get } = fixture();
  await create();
  await create();
  const [a, b] = devices();
  const issue = async (scope) => {
    const result = await post(
      "/admin/keys",
      { scope, device: a.id, days: "1" },
      "admin",
    ).expect(200);
    return result.text.match(/<code>([\w-]{43})<\/code>/)[1];
  };
  const api = (key, d = a, method = "get") => {
    const client = request(app);
    return client[method]("/api/devices/" + d.id).set(
      "Authorization",
      "Bearer " + key,
    );
  };
  const key = await issue("read");
  assert.ok(!(await get("admin", "/admin")).text.includes(key));
  assert.ok(
    !JSON.stringify(db.prepare("SELECT * FROM keys").all()).includes(key),
  );
  await api(key).expect(200);
  await api(key, b).expect(404);
  await api(key, a, "delete").expect(403);
  const id = db.prepare("SELECT id FROM keys").get().id;
  await post("/admin/keys/" + id + "/revoke", {}, "admin").expect(303);
  await api(key).expect(401);
  const expired = await issue("read");
  db.exec("UPDATE keys SET expires=0");
  await api(expired).expect(401);
  const revoke = await issue("revoke");
  await api(revoke).expect(403);
  await api(revoke, a, "delete").expect(200);
  await api(revoke, a, "delete").expect(401);
  assert.ok(db.prepare("SELECT 1 FROM audit WHERE event='api.DELETE'").get());
});

test("reject invalid portal session limits at startup", () => {
  for (const value of ["", "0", "-1", "1.5", "241", "Infinity", "30m"]) {
    assert.throws(
      () =>
        application({
          db: new DatabaseSync(":memory:"),
          env: { PORTAL_SESSION_MINUTES: value },
        }),
      /PORTAL_SESSION_MINUTES/,
    );
  }
});

for (const [minutes, lifetime, expected] of [
  [undefined, 18000, 14400],
  ["240", 300, 300],
  ["1", 3600, 60],
  ["30", 0, 0],
  ["30", -1, 0],
]) {
  test(`session limit ${minutes}, token lifetime ${lifetime}: OIDC discovery, S256 challenge, signed ID token, nonce, session and replay protection`, async (t) => {
    const now = Math.floor(Date.now() / 1000) * 1000;
    t.mock.timers.enable({ apis: ["Date"], now });
    const sessions = new Map();
    const { generateKeyPair, exportJWK, SignJWT } = await import("jose");
    const { calculatePKCECodeChallenge } = await import("openid-client");
    const { privateKey, publicKey } = await generateKeyPair("RS256");
    const issuer = "https://id.example/application/o/portal/";
    let params;
    const oidcFetch = async (url, opts) => {
      if (url === issuer + ".well-known/openid-configuration")
        return Response.json({
          issuer,
          authorization_endpoint: issuer + "authorize",
          token_endpoint: issuer + "token",
          jwks_uri: issuer + "jwks",
          id_token_signing_alg_values_supported: ["RS256"],
        });
      if (url === issuer + "jwks")
        return Response.json({
          keys: [{ ...(await exportJWK(publicKey)), kid: "test" }],
        });
      assert.equal(url, issuer + "token");
      const body = new URLSearchParams(opts.body);
      assert.equal(
        await calculatePKCECodeChallenge(body.get("code_verifier")),
        params.get("code_challenge"),
      );
      assert.equal(body.get("redirect_uri"), site + "/auth/callback");
      const id_token = await new SignJWT({
        nonce: params.get("nonce"),
        groups: ["admins"],
      })
        .setProtectedHeader({ alg: "RS256", kid: "test" })
        .setIssuedAt()
        .setExpirationTime(now / 1000 + lifetime)
        .setSubject("alice")
        .setAudience("portal")
        .setIssuer(issuer)
        .sign(privateKey);
      return Response.json({
        access_token: randomUUID(),
        token_type: "Bearer",
        id_token,
      });
    };
    const app = application({
      db: new DatabaseSync(":memory:"),
      env: {
        OIDC_ISSUER: issuer,
        PORTAL_SESSION_MINUTES: minutes,
        OIDC_CLIENT_ID: "portal",
        ADMIN_GROUP: "admins",
      },
      readSecret: () => randomUUID(),
      oidcFetch,
      sessions,
    });
    const start = await request(app).get("/login").expect(302);
    assert.match(start.headers["set-cookie"][0], /Max-Age=300;/);
    params = new URL(start.headers.location).searchParams;
    assert.equal(params.get("code_challenge_method"), "S256");
    const cookie = start.headers["set-cookie"][0].split(";")[0];
    const path = "/auth/callback?code=test&state=" + params.get("state");
    const response = await request(app)
      .get(path)
      .set("Cookie", cookie)
      .expect(expected ? 302 : 502);
    if (!expected) {
      assert.equal(sessions.size, 0);
      assert.ok(
        !response.headers["set-cookie"].some((c) =>
          c.startsWith("__Host-portal="),
        ),
      );
      return;
    }
    const session = response.headers["set-cookie"].find((s) =>
      s.startsWith("__Host-portal="),
    );
    const [sid, user] = [...sessions][0];
    const until = now + expected * 1000;
    assert.equal(user.until, until);
    assert.equal(user.admin, true);
    assert.ok(session.includes("Max-Age=" + expected + ";"));
    assert.ok(session.includes("Expires=" + new Date(until).toUTCString()));
    assert.match(session, /HttpOnly; Secure; SameSite=Lax/);
    await request(app)
      .get("/")
      .set("Cookie", session.split(";")[0])
      .expect(/Meine Geräte/);
    await request(app).get(path).set("Cookie", cookie).expect(403);
    const logout = () =>
      request(app)
        .post("/logout")
        .set("Origin", site)
        .set("Cookie", "__Host-portal=" + sid)
        .type("form")
        .send({ csrf: user.csrf });
    t.mock.timers.tick(expected * 1000 - 1);
    await request(app)
      .get("/")
      .set("Cookie", session.split(";")[0])
      .expect(/Meine Geräte/);
    assert.equal(user.until, until);
    if (minutes === "1") {
      const out = await logout().expect(303);
      assert.match(out.headers["set-cookie"][0], /__Host-portal=;.*1970/);
      assert.equal(sessions.size, 0);
    } else t.mock.timers.tick(1);
    await logout().expect(401);
  });
}

test("rendered form preserves same-origin POSTs and rejects invalid origin or CSRF", async () => {
  const { get, app, devices } = fixture();
  const page = await get("alice").expect(200);
  assert.equal(page.headers["referrer-policy"], "same-origin");
  assert.match(page.headers["content-security-policy"], /form-action 'self'/);
  const form = page.text.match(
    /<form method="post" action="\/devices">([\s\S]*?)<\/form>/,
  )[1];
  const fields = Object.fromEntries(
    [...form.matchAll(/type="hidden" name="(\w+)" value="([^"]+)"/g)].map(
      ([, name, value]) => [name, value],
    ),
  );
  assert.ok(fields.request && fields.csrf);
  const submit = (origin, csrf) => {
    const req = request(app)
      .post("/devices")
      .set("Cookie", "__Host-portal=alice")
      .type("form");
    if (origin !== undefined) req.set("Origin", origin);
    return req.send({
      name: "Test phone",
      type: "iPhone",
      request: fields.request,
      csrf,
    });
  };
  for (const origin of [
    undefined,
    "null",
    "https://foreign.example",
    site + ".example",
    "http://profile.example.org",
  ]) {
    await submit(origin, fields.csrf).expect(403);
  }
  for (const csrf of [undefined, "", "invalid", "bob"])
    await submit(site, csrf).expect(403);
  assert.equal(devices().length, 0);
  await submit(site, fields.csrf).expect(303).expect("Location", "/");
  assert.equal(devices().length, 1);
});

test("every rendered administrator and device form uses the same POST guards", async () => {
  const { get, post, devices } = fixture(async () => 7);
  await post(
    "/devices",
    { name: "Tablet", type: "iPad", request: randomUUID() },
    "admin",
  ).expect(303);
  const id = devices()[0].id;
  await post(
    "/admin/keys",
    { device: id, scope: "read", days: "1" },
    "admin",
  ).expect(200);
  const page = await get("admin", "/admin").expect(
    "Referrer-Policy",
    "same-origin",
  );
  page.text += (
    await get("admin").expect("Referrer-Policy", "same-origin")
  ).text;
  const actions = [
    ...page.text.matchAll(
      /<form method="post" action="([^"]+)"><input type="hidden" name="csrf" value="admin">/g,
    ),
  ].map((m) => m[1]);
  assert.equal(actions.length, page.text.match(/<form /g).length);
  for (const path of [
    "/logout",
    "/devices",
    "/admin/keys",
    "/admin/services/wg",
    "/admin/services/tls",
    grant(id),
    ...["dns", "tls", "retry", "revoke"].map(
      (action) => "/devices/" + id + "/" + action,
    ),
  ])
    assert.ok(actions.includes(path), path);
  assert.ok(
    actions.some((path) => /^\/admin\/keys\/[^/]+\/revoke$/.test(path)),
  );
  for (const path of actions) {
    await post(path, {}, "admin").set("Origin", "null").expect(403);
    await post(path, {}, "admin")
      .set("Origin", "https://foreign.example")
      .expect(403);
    await post(path, { csrf: "wrong" }, "admin").expect(403);
  }
  assert.equal(devices()[0].revoking, false);
});

test("the personal landing page never contains management data, even for an admin", async () => {
  const { app, get, create, post, devices } = fixture(async () => 7);
  await create("Private tablet");
  const other = devices()[0];
  const empty = await get("admin").expect(200);
  assert.match(empty.text, /Meine Geräte/);
  assert.match(empty.text, /href="\/admin"/);
  assert.match(empty.text, /<details class="add" open>/);
  assert.doesNotMatch(
    empty.text,
    /Private tablet|Dienstzugänge|Aktivitäten|Alle Geräte/,
  );
  await post(
    "/devices",
    { name: "My phone", type: "iPhone", request: randomUUID() },
    "admin",
  ).expect(303);
  const own = await get("admin").expect(200);
  assert.match(own.text, /My phone/);
  assert.ok(!own.text.includes(other.id));
  assert.doesNotMatch(own.text, /action="\/admin|class="add" open/);
  assert.doesNotMatch((await get("alice")).text, /Verwaltung|My phone/);
  await request(app).get("/admin").expect(401);
  for (const path of ["/admin", "/admin/", "/ADMIN"])
    await get("alice", path).expect(403);
  const management = await get("admin", "/admin").expect(200);
  for (const value of [
    "My phone",
    "Private tablet",
    other.id,
    other.tag,
    "Alle Geräte",
    "Dienstzugänge",
    "API-Schlüssel",
    "Aktivitäten",
    "WireGuard freigeben",
  ])
    assert.ok(management.text.includes(value), value);
  assert.ok(!management.text.includes("/devices/" + other.id + "/tls-profile"));
  for (const page of [own, management]) {
    const nonce = page.text.match(/<script nonce="([^"]+)"/)[1];
    assert.ok(
      nonce !== "undefined" &&
        page.headers["content-security-policy"].includes(
          "'nonce-" + nonce + "'",
        ),
    );
    assert.match(page.headers["content-security-policy"], /connect-src 'self'/);
    assert.match(page.text, /Portalversion/);
    assert.match(
      page.text,
      /<details class="revoke">.*type="checkbox" required.*Endgültig widerrufen/,
    );
  }
});

test("service rows distinguish errors, pending approval, paused and downloadable profiles", async () => {
  const { create, get, post, devices } = fixture(async (k) => {
    if (k === "tls") throw Error("error");
    return 7;
  });
  await create("X".repeat(60));
  const html = (await get("alice")).text;
  assert.match(html, /state pending">Adminfreigabe erforderlich/);
  assert.match(html, /state ready">Download bereit/);
  assert.match(html, /state failed">Prüfung fehlgeschlagen/);
  assert.ok(
    html.indexOf("ohne AdGuard-Filter") < html.indexOf("Mit Fallback laden"),
  );
  assert.ok(!html.includes("/tls-profile"));
  await post("/admin/services/wg", { mode: "pause" }, "admin")
    .expect(303)
    .expect("Location", "/admin");
  assert.match((await get("admin", "/admin")).text, /WireGuard fortsetzen/);
  await post("/devices/" + devices()[0].id + "/revoke", {}, "bob").expect(404);
});

test("paused services hide working downloads until resumed and keep the administration context", async () => {
  const { post, create, get, devices } = fixture(async () => 7);
  await create();
  const url = "/devices/" + devices()[0].id + "/tls-profile";
  assert.ok((await get("alice")).text.includes(url));
  for (const mode of ["pause", "resume"]) {
    await post("/admin/services/tls", { mode }, "admin")
      .expect(303)
      .expect("Location", "/admin");
    const page = await get("alice");
    assert.equal(page.text.includes(url), mode === "resume");
    assert.equal(page.text.includes("Dienst pausiert"), mode === "pause");
  }
  await post(
    "/devices/" + devices()[0].id + "/retry",
    { view: "admin" },
    "alice",
  )
    .expect(303)
    .expect("Location", "/");
});
