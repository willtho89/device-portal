import test from "node:test";
import assert from "node:assert/strict";
import request from "supertest";
import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";
import { parse } from "plist";
import { application } from "../src/server.js";
import { site, fixture, grant } from "./fixtures.js";

test("isolated devices, idempotent submission, unique Apple payloads and partial status", async () => {
  const { devices, post, create, get } = fixture();
  const id = randomUUID();
  await create("A & <B>", id);
  await create("A & <B>", id);
  await create();
  const [a, b] = devices();
  assert.equal(devices().length, 2);
  assert.notEqual(a.tag, b.tag);
  assert.equal(a.wg.status, "approval");
  assert.equal(a.tls.status, "missing");
  assert.equal(a.dns.status, "ready");
  assert.ok((await get("alice")).text.includes("A &amp; &lt;B&gt;"));
  assert.ok(!(await get("bob")).text.includes(a.id));
  assert.ok((await get("admin", "/admin")).text.includes(a.id));
  const root = "/devices/" + a.id + "/";
  for (const action of ["wg", "dns", "tls", "password", "revoke", "retry"])
    await post(root + action, {}, "bob").expect(404);
  await post(root + "dns", {}, "admin").expect(403);
  await post(root + "wg").expect(403);
  const result = await post(root + "dns")
    .expect(200)
    .expect("Cache-Control", /no-store/)
    .expect("Content-Type", /apple/);
  const data = parse(result.text);
  assert.equal(data.PayloadUUID, a.id);
  const payload = data.PayloadContent[0];
  assert.equal(payload.PayloadType, "com.apple.dnsSettings.managed");
  assert.equal(payload.DNSSettings.DNSProtocol, "HTTPS");
  assert.equal(
    payload.DNSSettings.ServerURL,
    "https://adguard.example.org/dns-query/" + a.tag,
  );
  assert.match(a.tag, /^dp-[a-f0-9]{24}$/);
  await post(root + "revoke").expect(303);
  await post(root + "dns").expect(403);
  await post(root + "retry").expect(303);
  assert.equal(devices()[0].dns.status, "revoked");
});

test("administrator pause blocks downloads and preserves pending revocation", async () => {
  const { post, create, devices } = fixture(async (k, d, a) =>
    a === "ensure" ? 9 : "test",
  );
  await create();
  const path = "/devices/" + devices()[0].id + "/";
  await post(grant(devices()[0].id), {}, "admin").expect(303);
  await post("/admin/services/wg", { mode: "pause" }, "admin").expect(303);
  await post(path + "wg").expect(403);
  await post(path + "revoke").expect(303);
  assert.equal(devices()[0].wg.status, "paused");
  await post("/admin/services/wg", { mode: "resume" }, "admin").expect(303);
  await post(path + "retry").expect(303);
  assert.equal(devices()[0].wg.status, "revoked");
});
test("devices survive a SQLite restart while sessions expire", async () => {
  const { mkdtempSync, unlinkSync, rmdirSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(tmpdir() + "/portal-");
  const path = dir + "/portal.db";
  const alice = { owner: "alice", csrf: "csrf", until: Date.now() + 60000 };
  let db = new DatabaseSync(path);
  try {
    const app = application({
      db,
      env: {},
      sessions: new Map([["old", alice]]),
    });
    await request(app)
      .post("/devices")
      .set("Cookie", "__Host-portal=old")
      .set("Origin", site)
      .type("form")
      .send({
        request: randomUUID(),
        csrf: "csrf",
        name: "Tablet",
        type: "iPad",
      })
      .expect(303);
    db.close();
    db = new DatabaseSync(path);
    const restarted = application({
      db,
      env: {},
      sessions: new Map([["new", alice]]),
    });
    await request(restarted)
      .get("/")
      .set("Cookie", "__Host-portal=old")
      .expect(/Mit Authentik/);
    await request(restarted)
      .get("/")
      .set("Cookie", "__Host-portal=new")
      .expect(/Tablet/);
  } finally {
    db.close();
    unlinkSync(path);
    rmdirSync(dir);
  }
});

test("DNS failover is explicit, Apple-only and keeps the existing profile identity", async () => {
  const { get, post, devices } = fixture();
  for (const type of ["iPhone", "iPad"]) {
    await post("/devices", { name: type, type, request: randomUUID() }).expect(
      303,
    );
    const d = devices().find((row) => row.type === type);
    const path = "/devices/" + d.id + "/dns";
    const page = await get("alice").expect("Referrer-Policy", "same-origin");
    const warning = page.text.indexOf(
      "ohne Verschlüsselung und ohne AdGuard-Filter",
    );
    assert.ok(
      warning >= 0 && warning < page.text.indexOf('action="' + path + '"'),
    );
    assert.match(page.text, /iOS und iPadOS 26/);
    const modes = [
      ...page.text.matchAll(
        /<form method="post" action="([^"]+)"[^>]*>[^]*?<\/form>/g,
      ),
    ]
      .filter((m) => m[1] === path)
      .map((m) => m[0].match(/name="mode" value="([^"]+)"/)[1]);
    assert.deepEqual(modes, ["failover", "strict"]);
    const load = async (body) =>
      parse(
        (
          await post(path, body)
            .expect(200)
            .expect("Content-Type", /apple/)
            .expect("Cache-Control", /no-store/)
        ).text,
      );
    const strict = await load({ mode: "strict" });
    assert.deepEqual(strict, await load({}));
    assert.equal(strict.PayloadIdentifier, "org.example.profile." + d.id);
    assert.equal(strict.PayloadUUID, d.id);
    assert.equal(strict.PayloadContent.length, 1);
    const payload = strict.PayloadContent[0];
    assert.equal(payload.PayloadIdentifier, strict.PayloadIdentifier + ".dns");
    assert.equal(payload.PayloadUUID, d.uuid);
    assert.equal(payload.PayloadType, "com.apple.dnsSettings.managed");
    assert.deepEqual(payload.DNSSettings, {
      DNSProtocol: "HTTPS",
      ServerURL: "https://adguard.example.org/dns-query/" + d.tag,
    });
    const fallback = await load({ mode: "failover" });
    payload.DNSSettings.AllowFailover = true;
    assert.deepEqual(fallback, strict);
    for (const mode of modes) {
      await post(path, { mode }, "bob").expect(404);
      await post(path, { mode }, "admin").expect(403);
      await post(path, { mode, csrf: "invalid" }).expect(403);
      await post(path, { mode }).set("Origin", "null").expect(403);
    }
    await post(path, { mode: "unknown" }).expect(400);
    await post(path, { mode: ["strict", "failover"] }).expect(400);
    await post("/devices/" + d.id + "/revoke").expect(303);
    for (const mode of modes) await post(path, { mode }).expect(403);
  }
});

test("on-demand password requires the owner, active access, Origin, CSRF and a script request", async () => {
  const secret = randomUUID();
  let reads = 0;
  const { app, post, get, create, devices, db } = fixture(async (k, d, a) => {
    if (a === "password") {
      reads++;
      return secret;
    }
    return 1;
  });
  await create();
  const path = "/devices/" + devices()[0].id + "/password";
  const page = await get("alice").expect("Cache-Control", /no-store/);
  assert.ok(!page.text.includes(secret));
  assert.ok(page.text.includes('data-password-url="' + path + '"'));
  assert.ok(!page.text.includes('action="' + path + '"'));
  assert.ok(!(await get("admin", "/admin")).text.includes("data-password-url"));
  assert.match(page.text, /<code hidden dir="ltr"><\/code>/);
  const [, nonce, integrity] = page.text.match(
    /<script nonce="([^"]+)" integrity="([^"]+)" defer src="\/password.js"><\/script>/,
  );
  const csp = page.headers["content-security-policy"];
  assert.ok(csp.includes("script-src 'nonce-" + nonce + "';"));
  assert.ok(csp.includes("connect-src 'self'"));
  assert.ok(!(await get("alice")).text.includes(nonce));
  await request(app)
    .get("/")
    .expect("Content-Security-Policy", /script-src 'none'/);
  const js = await request(app)
    .get("/password.js")
    .expect(200)
    .expect("Content-Type", /javascript/)
    .expect("Cache-Control", /no-store/);
  const { createHash } = await import("node:crypto");
  assert.equal(
    integrity,
    "sha384-" + createHash("sha384").update(js.text).digest("base64"),
  );
  const read = (who = "alice", data = {}) =>
    post(path, data, who).set("X-Portal-Request", "password");
  await request(app).get(path).set("Cookie", "__Host-portal=alice").expect(404);
  await post(path).expect(403);
  await read("unknown").expect(401);
  await read("admin").expect(403);
  await read("bob").expect(404);
  await read("alice", { csrf: "wrong" }).expect(403);
  await read().set("Origin", "null").expect(403);
  await read().set("Origin", "https://foreign.example").expect(403);
  assert.equal(reads, 0);
  const result = await read()
    .expect(200)
    .expect("Cache-Control", /no-store/)
    .expect("Content-Type", /application\/json/);
  assert.equal(result.headers.etag, undefined);
  assert.deepEqual(result.body, { password: secret });
  await post("/devices/" + devices()[0].id + "/revoke").expect(303);
  await read().expect(403);
  assert.equal(reads, 1);
  assert.ok(
    !JSON.stringify(db.prepare("SELECT * FROM audit").all()).includes(secret),
  );
  assert.ok(!JSON.stringify(devices()).includes(secret));
});

test("deployment settings preserve both Apple identifiers and escape UI text", async () => {
  const { identityProfile, profile } = await import("../src/services.js");
  const { home } = await import("../src/ui.js");
  const d = {
    id: randomUUID(),
    uuid: randomUUID(),
    tag: "test-device",
    name: "Phone",
    type: "iPhone",
    owner: "alice",
    wg: { approved: true, status: "ready" },
    dns: { status: "ready" },
    tls: {
      status: "ready",
      profileUUID: randomUUID(),
      identityUUID: randomUUID(),
    },
  };
  const env = {
    PROFILE_PREFIX: "net.example.private",
    PROFILE_BRAND: "Example & Co",
  };
  assert.equal(
    parse(profile(d, "https://dns.example", true, env.PROFILE_PREFIX))
      .PayloadIdentifier,
    env.PROFILE_PREFIX + ".profile." + d.id,
  );
  const apple = parse(identityProfile(d, Buffer.from("fixture"), env));
  assert.equal(apple.PayloadIdentifier, env.PROFILE_PREFIX + ".mtls." + d.id);
  assert.equal(apple.PayloadDisplayName, "Example & Co – Phone (mTLS)");
  const html = home(
    { owner: "alice", csrf: "test" },
    [d],
    null,
    "test",
    "test",
    null,
    { brand: env.PROFILE_BRAND, ssid: "<Home>" },
  );
  assert.ok(
    html.includes("&lt;Home&gt;") &&
      html.includes("Example &amp; Co") &&
      !html.includes("<Home>"),
  );
});

test("pausing mTLS before a delayed response prevents delivery", async () => {
  for (const action of ["tls", "tls-profile", "password"]) {
    const started = Promise.withResolvers();
    const response = Promise.withResolvers();
    const { post, create, devices } = fixture(async (k, d, a) => {
      if (a === "ensure") return 9;
      started.resolve();
      return response.promise;
    });
    await create();
    const pending = post("/devices/" + devices()[0].id + "/" + action)
      .set("X-Portal-Request", "password")
      .expect(403)
      .then((r) => r);
    await started.promise;
    await post("/admin/services/tls", { mode: "pause" }, "admin").expect(303);
    response.resolve(Buffer.from("fixture"));
    await pending;
  }
});
