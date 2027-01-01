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
  assert.ok(!(await get("admin")).text.includes(key));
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

test("OIDC discovery, S256 challenge, signed ID token, nonce, session and replay protection", async () => {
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
      .setExpirationTime("5m")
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
      OIDC_CLIENT_ID: "portal",
      ADMIN_GROUP: "admins",
    },
    readSecret: () => randomUUID(),
    oidcFetch,
  });
  const start = await request(app).get("/login").expect(302);
  params = new URL(start.headers.location).searchParams;
  assert.equal(params.get("code_challenge_method"), "S256");
  const cookie = start.headers["set-cookie"][0].split(";")[0];
  const path = "/auth/callback?code=test&state=" + params.get("state");
  const response = await request(app)
    .get(path)
    .set("Cookie", cookie)
    .expect(302);
  const session = response.headers["set-cookie"].find((s) =>
    s.startsWith("__Host-portal="),
  );
  assert.match(session, /HttpOnly; Secure; SameSite=Lax/);
  await request(app)
    .get("/")
    .set("Cookie", session.split(";")[0])
    .expect(/Alle Geräte/);
  await request(app).get(path).set("Cookie", cookie).expect(403);
});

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
  const page = await get("admin").expect("Referrer-Policy", "same-origin");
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
