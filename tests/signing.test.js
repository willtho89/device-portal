import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { parse } from "plist";
import { connect } from "../src/services.js";
import { profileSigner } from "../src/signing.js";
import {
  mkdtempSync,
  writeFileSync,
  chmodSync,
  unlinkSync,
  readdirSync,
  rmdirSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fixture } from "./fixtures.js";

function signerFixture(t, self) {
  const dir = mkdtempSync(join(tmpdir(), "portal-cms-"));
  t.after(() => {
    for (const name of readdirSync(dir)) unlinkSync(join(dir, name));
    rmdirSync(dir);
  });
  const run = (...args) =>
    execFileSync("openssl", args, {
      cwd: dir,
      stdio: ["ignore", "pipe", "ignore"],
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
  const ca = "basicConstraints=critical,CA:TRUE";
  const ext = [
    "basicConstraints=critical,CA:FALSE",
    "keyUsage=critical,digitalSignature",
    "extendedKeyUsage=codeSigning",
  ];
  if (self)
    run(
      ...gen,
      "-x509",
      "-subj",
      "/CN=Test signer",
      "-keyout",
      "signer.key",
      "-out",
      "signer.pem",
      ...ext.flatMap((s) => ["-addext", s]),
    );
  else {
    run(
      ...gen,
      "-x509",
      "-subj",
      "/CN=Test root",
      "-keyout",
      "root.key",
      "-out",
      "roots.pem",
      "-addext",
      ca,
    );
    function issue(name, key, issuer, issuerKey, extensions) {
      run(...gen, "-subj", "/CN=" + name, "-keyout", key, "-out", "req.csr");
      writeFileSync(join(dir, "ext"), extensions.join("\n"));
      run(
        "x509",
        "-req",
        "-in",
        "req.csr",
        "-CA",
        issuer,
        "-CAkey",
        issuerKey,
        "-extfile",
        "ext",
        "-out",
        name + ".pem",
      );
    }
    issue("intermediates", "intermediate.key", "roots.pem", "root.key", [ca]);
    issue("signer", "signer.key", "intermediates.pem", "intermediate.key", ext);
  }
  return dir;
}
for (const mode of ["self-signed", "required"])
  test(
    "attached CMS protects separate profiles in " + mode + " mode",
    async (t) => {
      const dir = signerFixture(t, mode === "self-signed");
      const signProfile = profileSigner(mode, dir);
      const pfx = Buffer.from("synthetic-profile-payload");
      const use = connect({});
      const { create, post, devices, get } = fixture(
        async (k, d, a) =>
          k === "tls" ? (a === "ensure" ? 1 : pfx) : use(k, d, a),
        { signProfile },
      );
      await create();
      await create("Tablet");
      const [d, other] = devices();
      const root = "/devices/" + d.id + "/";
      const args = [
        "cms",
        "-verify",
        "-binary",
        "-inform",
        "DER",
        "-purpose",
        "any",
        "-CAfile",
        join(dir, mode === "self-signed" ? "signer.pem" : "roots.pem"),
        "-no-CApath",
        "-no-CAstore",
      ];
      for (const [action, body] of [
        ["dns", { mode: "strict" }],
        ["dns", { mode: "failover" }],
        ["tls-profile", {}],
      ]) {
        const res = await post(root + action, body)
          .buffer(true)
          .parse((r, done) => {
            const bytes = [];
            r.on("data", (b) => bytes.push(b));
            r.on("end", () => done(null, Buffer.concat(bytes)));
          })
          .expect(200)
          .expect("Cache-Control", /no-store/);
        const verified = spawnSync("openssl", args, { input: res.body });
        assert.equal(verified.status, 0);
        const doc = parse(verified.stdout.toString());
        assert.equal(doc.PayloadContent.length, 1);
        const inner = doc.PayloadContent[0];
        if (action === "dns")
          assert.equal(
            inner.DNSSettings.AllowFailover ?? false,
            body.mode === "failover",
          );
        else {
          assert.deepEqual(Buffer.from(inner.PayloadContent), pfx);
          assert.equal(inner.PayloadType, "com.apple.security.pkcs12");
          assert.ok(!("Password" in inner));
        }
        const tampered = Buffer.from(res.body);
        const offset = tampered.indexOf(Buffer.from("PayloadDisplayName"));
        assert.ok(offset > 0);
        tampered[offset] ^= 1;
        assert.notEqual(
          spawnSync("openssl", args, { input: tampered }).status,
          0,
        );
      }
      assert.ok((await get("alice")).text.includes(root + "tls-profile"));
      assert.ok(
        !(await get("admin", "/admin")).text.includes(root + "tls-profile"),
      );
      await post(root + "tls-profile", {}, "bob").expect(404);
      await post(root + "tls-profile", {}, "admin").expect(403);
      await post(root + "tls-profile", { csrf: "bad" }).expect(403);
      await post(root + "tls-profile")
        .set("Origin", "null")
        .expect(403);
      await post("/admin/services/tls", { mode: "pause" }, "admin").expect(303);
      await post(root + "tls-profile").expect(403);
      await post("/admin/services/tls", { mode: "resume" }, "admin").expect(
        303,
      );
      await post("/devices/" + other.id + "/tls-profile").expect(200);
      const [first, second] = devices();
      assert.notEqual(first.tls.profileUUID, second.tls.profileUUID);
      assert.throws(() => profileSigner("off", dir)("xml"));
      chmodSync(join(dir, "signer.key"), 0o644);
      for (const a of ["dns", "tls-profile"]) {
        const failure = await post(root + a).expect(503);
        assert.ok(
          !failure.text.includes("<plist") &&
            !failure.headers["content-disposition"],
        );
      }
      await post(root + "tls").expect(200);
      await post(root + "revoke").expect(303);
      await post(root + "tls-profile").expect(403);
    },
  );

import {
  appleWireGuard,
  newCombinedProfile,
  deviceLabel,
} from "../src/apple-wireguard.js";
import { randomUUID, randomBytes, generateKeyPairSync } from "node:crypto";
import { grant, network, base64 } from "./fixtures.js";
import { policy, profile } from "../src/wireguard.js";

test("Apple VPN downloads retain unique public IDs and exact tunnel names", async (t) => {
  const dir = signerFixture(t, true);
  const signer = profileSigner("self-signed", dir);
  const profiles = new Map();
  let fail = false;
  const { post, create, devices, get } = fixture(
    async (k, d, a) => {
      if (k !== "wg") return d.tag;
      if (a === "revoke") return;
      if (a === "ensure") {
        const pair = generateKeyPairSync("x25519").privateKey.export({
          format: "jwk",
        });
        const n = profiles.size + 2;
        Object.assign(d.wg, {
          publicKey: base64(pair.x),
          ipv4Address: "10.5.0." + n,
          ipv6Address: "fd10::" + n,
        });
        profiles.set(
          d.id,
          `[Interface]
PrivateKey = ${base64(pair.d)}
Address = 10.5.0.${n}/32, fd10::${n}/128
MTU = 1420
[Peer]
PublicKey = ${network.WG_SERVER_PUBLIC_KEY}
PresharedKey = ${randomBytes(32).toString("base64")}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
Endpoint = vpn.example:51820`,
        );
        return d.wg.publicKey;
      }
      return profile(profiles.get(d.id), d.wg, policy(network), a);
    },
    {
      env: { PROFILE_SIGNING: "self-signed" },
      signProfile: (xml) =>
        fail === "unsigned" ? Buffer.from(xml) : fail ? null : signer(xml),
    },
  );
  await create("iPhone Büro");
  await create("iPhone Büro");
  await post("/devices", {
    type: "iPad",
    name: '../<Müller> & Söhne: "Café" 📱',
    request: randomUUID(),
  }).expect(303);
  const names = new Set(),
    ids = new Set();
  for (const d of devices()) {
    const url = "/devices/" + d.id + "/wg";
    const body = (mode) => ({ mode, format: "mobileconfig" });
    await post(url, body("local")).expect(403);
    await post(grant(d.id), {}, "admin").expect(303);
    await post(url, body("full"), "admin").expect(403);
    await post(url, body("local"), "bob").expect(404);
    await post(url, body("custom")).expect(400);
    for (const mode of ["local", "full"]) {
      let previous;
      for (let i = 0; i < 2; i++) {
        const res = await post(url, body(mode))
          .buffer(true)
          .parse((r, done) => {
            const chunks = [];
            r.on("data", (b) => chunks.push(b));
            r.on("end", () => done(null, Buffer.concat(chunks)));
          })
          .expect(200)
          .expect("Cache-Control", /no-store/)
          .expect("Content-Type", /application\/x-apple-aspen-config/);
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
            join(dir, "signer.pem"),
            "-no-CApath",
            "-no-CAstore",
          ],
          { input: res.body, stdio: ["pipe", "pipe", "ignore"] },
        );
        const doc = parse(xml.toString()),
          vpn = doc.PayloadContent[0];
        const label =
          d.type === "iPad" ? "Mueller-Soehne-Cafe" : "iPhone-Buero";
        const filename =
          "portal-wireguard-" +
          label +
          "-" +
          mode +
          "-" +
          doc.PayloadUUID +
          ".mobileconfig";
        assert.equal(
          res.headers["content-disposition"],
          'attachment; filename="' + filename + '"',
        );
        assert.ok(!filename.includes(d.id) && !filename.includes(d.uuid));
        assert.equal(
          doc.PayloadDisplayName,
          "WireGuard " + mode + " · " + d.name,
        );
        if (d.type === "iPad")
          assert.ok(xml.toString().includes("&lt;Müller&gt; &amp; Söhne"));
        const saved = devices().find((device) => device.id === d.id).wg
          .appleProfiles[mode];
        assert.equal(doc.PayloadUUID, saved.profile);
        assert.equal(vpn.PayloadUUID, saved.payload);
        assert.equal(
          doc.PayloadIdentifier,
          "org.example.wireguard." + saved.profile,
        );
        assert.equal(vpn.PayloadIdentifier, doc.PayloadIdentifier + ".vpn");
        assert.equal(vpn.PayloadDisplayName, mode);
        assert.equal(vpn.UserDefinedName, mode);
        assert.equal(vpn.VPNSubType, "com.wireguard.ios");
        assert.ok(
          vpn.VendorConfig.WgQuickConfig.includes(
            "AllowedIPs = " +
              (mode === "local" ? network.WG_HOME_CIDRS : "0.0.0.0/0, ::/0"),
          ),
        );
        assert.equal(vpn.VPN.OnDemandEnabled, mode === "local" ? 1 : 0);
        assert.deepEqual(
          vpn.VPN.OnDemandRules,
          mode === "local"
            ? [
                {
                  Action: "Disconnect",
                  InterfaceTypeMatch: "WiFi",
                  SSIDMatch: ["HomeWiFi"],
                },
                { Action: "Connect", InterfaceTypeMatch: "WiFi" },
                { Action: "Connect", InterfaceTypeMatch: "Cellular" },
              ]
            : undefined,
        );
        const identity = [
          filename,
          doc.PayloadIdentifier,
          vpn.PayloadUUID,
          vpn.PayloadIdentifier,
        ];
        if (i) assert.deepEqual(identity, previous);
        else {
          previous = identity;
          names.add(filename);
          ids.add(doc.PayloadUUID);
          ids.add(vpn.PayloadUUID);
          t.diagnostic(filename);
        }
      }
    }
  }
  assert.equal(names.size, 6);
  assert.equal(ids.size, 12);
  assert.match((await get("alice")).text, /local · Apple-Profil laden/);
  assert.doesNotMatch(
    (await get("admin", "/admin")).text,
    /Apple-Profil laden/,
  );
  const id = devices()[0].id;
  fail = "unsigned";
  await post("/devices/" + id + "/wg", {
    mode: "local",
    format: "mobileconfig",
  }).expect(503);
  fail = true;

  await post("/devices/" + id + "/wg", {
    mode: "combined",
    format: "mobileconfig",
  }).expect(503);
  await post("/devices/" + id + "/wg", {
    mode: "local",
    format: "mobileconfig",
  }).expect(503);
  fail = false;
  await post(grant(id).replace("grant", "block"), {}, "admin").expect(303);
  await post("/devices/" + id + "/wg", {
    mode: "full",
    format: "mobileconfig",
  }).expect(403);
});
test("unsafe or empty labels fall back to the device class", () => {
  for (const value of [
    "../📱",
    "IMEI 123456789012345",
    "aa:bb:cc:dd:ee:ff",
    "\r\n",
    "🎉",
    randomUUID(),
  ])
    assert.equal(deviceLabel(value, "iPad"), "iPad");
  assert.equal(deviceLabel("Straße / Küche #3", "iPhone"), "Strasse-Kueche-3");
});

test("combined profiles keep stable, device-specific filenames and escaped names", () => {
  const d = {
    name: "Müller & <Café>",
    type: "iPad",
    wg: { appleProfiles: { combined: newCombinedProfile() } },
  };
  const source =
    "[Peer]\nAllowedIPs = 192.0.2.0/24\nEndpoint = vpn.invalid:51820\n";
  const first = appleWireGuard(d, "combined", source);
  const custom = parse(
    appleWireGuard(d, "combined", source, {
      WG_HOME_SSID: "Test & <Wi-Fi>",
      PROFILE_PREFIX: "net.example",
    }).xml,
  );
  assert.deepEqual(custom.PayloadContent[0].VPN.OnDemandRules[0].SSIDMatch, [
    "Test & <Wi-Fi>",
  ]);
  assert.equal(
    custom.PayloadIdentifier,
    "net.example.wireguard." + d.wg.appleProfiles.combined.profile,
  );
  for (const ssid of ["", "bad\n", "ä".repeat(17)])
    assert.throws(() =>
      appleWireGuard(d, "combined", source, { WG_HOME_SSID: ssid }),
    );
  assert.deepEqual(
    appleWireGuard(structuredClone(d), "combined", source),
    first,
  );
  assert.equal(parse(first.xml).PayloadDisplayName, "WireGuard · " + d.name);
  assert.equal(
    first.filename,
    "portal-wireguard-Mueller-Cafe-combined-" +
      d.wg.appleProfiles.combined.profile +
      ".mobileconfig",
  );
  d.wg.appleProfiles.combined = newCombinedProfile();
  assert.notEqual(
    appleWireGuard(d, "combined", source).filename,
    first.filename,
  );
  assert.throws(() => appleWireGuard(d, "combined", source + source));
});

test("complete profile verifies CMS, preserves four payloads and isolates matching device names", async (t) => {
  const dir = signerFixture(t, false),
    signProfile = profileSigner("required", dir);
  const secrets = new Map(),
    calls = [];
  const dns = connect({ DOH_URL: "https://dns.example" });
  const { post, create, devices, get, db } = fixture(
    async (k, d, a) => {
      calls.push([k, a]);
      if (k === "dns") return dns(k, d, a);
      if (k === "tls") return a === "ensure" ? 1 : secrets.get(d.id).pfx;
      if (a === "ensure") {
        const key = generateKeyPairSync("x25519").privateKey.export({
          format: "jwk",
        });
        const n = secrets.size + 2;
        Object.assign(d.wg, {
          publicKey: base64(key.x),
          ipv4Address: "10.5.0." + n,
          ipv6Address: "fd10::" + n,
        });
        const { native } = await import("./fixtures.js");
        const conf = native
          .replace(/^PrivateKey = .+$/m, "PrivateKey = " + base64(key.d))
          .replace("10.5.0.2", d.wg.ipv4Address)
          .replace("fd10::2", d.wg.ipv6Address);
        secrets.set(d.id, { conf, pfx: randomBytes(72) });
        return d.wg.publicKey;
      }
      return profile(secrets.get(d.id).conf, d.wg, policy(network), a);
    },
    {
      env: { PROFILE_SIGNING: "required", WG_HOME_SSID: "Test & <Wi-Fi>" },
      signProfile,
    },
  );
  const ids = new Set(),
    identifiers = new Set();
  for (let n = 0; n < 2; n++) {
    await create("Büro & Alltag");
    const d = devices()[n],
      url = "/devices/" + d.id + "/complete";
    await post(url).expect(403);
    await post(grant(d.id), {}, "admin").expect(303);
    await post(url, {}, "bob").expect(404);
    await post(url, {}, "admin").expect(403);
    await post(url, { csrf: "invalid" }).expect(403);
    const before = devices()[n];
    let previous;
    for (let i = 0; i < 2; i++) {
      calls.length = 0;
      const res = await post(url)
        .buffer(true)
        .parse((r, done) => {
          const chunks = [];
          r.on("data", (b) => chunks.push(b));
          r.on("end", () => done(null, Buffer.concat(chunks)));
        })
        .expect(200)
        .expect("Cache-Control", /no-store/)
        .expect("Content-Type", /apple-aspen-config/);
      assert.deepEqual(calls, [
        ["dns", "download"],
        ["wg", "home"],
        ["tls", "download"],
      ]);
      const verified = spawnSync(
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
          join(dir, "roots.pem"),
          "-no-CApath",
          "-no-CAstore",
        ],
        { input: res.body },
      );
      assert.equal(verified.status, 0);
      const doc = parse(verified.stdout.toString());
      assert.equal(doc.PayloadDisplayName, "Komplettprofil · " + d.name);
      const all = [doc, ...doc.PayloadContent];
      assert.deepEqual(
        all.map((p) => p.PayloadType),
        [
          "Configuration",
          "com.apple.dnsSettings.managed",
          "com.apple.security.pkcs12",
          "com.apple.vpn.managed",
          "com.apple.vpn.managed",
        ],
      );
      const identity = all.map((p) => [p.PayloadUUID, p.PayloadIdentifier]);
      if (i) assert.deepEqual(identity, previous);
      else
        for (const [uuid, id] of identity) {
          ids.add(uuid);
          identifiers.add(id);
        }
      previous = identity;
      assert.ok(
        all.every(
          (p) =>
            p.PayloadVersion === 1 && ![d.id, d.uuid].includes(p.PayloadUUID),
        ),
      );
      const [resolver, cert, local, full] = doc.PayloadContent;
      assert.equal(
        resolver.DNSSettings.ServerURL,
        "https://dns.example/dns-query/" + d.tag,
      );
      assert.equal(resolver.DNSSettings.AllowFailover, undefined);
      assert.equal(cert.Password, undefined);
      assert.ok(Buffer.from(cert.PayloadContent).equals(secrets.get(d.id).pfx));
      for (const vpn of [local, full]) {
        assert.ok(
          vpn.VendorConfig.WgQuickConfig ===
            profile(
              secrets.get(d.id).conf,
              before.wg,
              policy(network),
              vpn === local ? "home" : "all",
            ),
        );
      }
      assert.deepEqual(local.VPN.OnDemandRules[0].SSIDMatch, [
        "Test & <Wi-Fi>",
      ]);
      assert.equal(local.VPN.OnDemandEnabled, 1);
      assert.equal(full.VPN.OnDemandEnabled, 0);
      assert.deepEqual(
        [local.UserDefinedName, full.UserDefinedName],
        ["local", "full"],
      );
      const { completeProfile, ...after } = devices()[n];
      assert.equal(completeProfile.profile, doc.PayloadUUID);
      assert.deepEqual(after, before);
    }
  }
  assert.equal(ids.size, 10);
  assert.equal(identifiers.size, 10);
  const page = (await get("alice")).text;
  assert.doesNotMatch(
    page,
    /Profil aktualisieren|Apple-Komplettprofil<\/strong><span/,
  );
  assert.equal(page.match(/Komplettprofil laden/g)?.length, 2);
  for (const { id } of devices()) {
    assert.equal(
      page.split('action="/devices/' + id + '/complete"').length - 1,
      1,
    );
  }
  assert.match(
    page,
    /Für Updates lade das Profil erneut\. Bestätige die Installation jedes Mal manuell in den Einstellungen\./,
  );
  assert.doesNotMatch(
    (await get("admin", "/admin")).text,
    /Komplettprofil laden|\/complete"/,
  );
  assert.doesNotMatch(
    JSON.stringify(db.prepare("SELECT * FROM audit").all()),
    /PrivateKey|PresharedKey|dns-query/,
  );
});

test("complete downloads fail closed for absent services, signing faults and concurrent revocation", async (t) => {
  const { native, inventory } = await import("./fixtures.js");
  const dns = connect({});
  let fault, release, started;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  const pending = new Promise((resolve) => {
    started = resolve;
  });
  const use = async (k, d, a) => {
    if (a === "revoke") return;
    if (a === "ensure") {
      if (k === "wg") Object.assign(d.wg, inventory);
      return k === "dns" ? d.tag : 1;
    }
    if (k === fault) throw Error("synthetic-secret");
    if (k === "dns") return dns(k, d, a);
    if (k === "wg") return profile(native, d.wg, policy(network), a);
    if (fault === "delay") {
      started();
      await gate;
    }
    return Buffer.from("synthetic-secret");
  };
  const signer = profileSigner("self-signed", signerFixture(t, true));
  for (const mode of ["off", "self-signed"]) {
    const { post, create, devices, db, get } = fixture(use, {
      env: { PROFILE_SIGNING: mode },
      signProfile: (xml) => {
        if (fault === "sign") throw Error("synthetic-secret");
        if (fault === "unsigned") return Buffer.from(xml);
        return signer(xml);
      },
    });
    await create();
    const id = devices()[0].id,
      root = "/devices/" + id + "/",
      url = root + "complete";
    await post(grant(id), {}, "admin").expect(303);
    if (mode === "off") {
      await post(url).expect(503);
      assert.doesNotMatch(
        (await get("alice")).text,
        /Komplettprofil laden|\/complete"/,
      );
      continue;
    }
    for (const kind of ["dns", "tls", "wg"]) {
      db.prepare("INSERT INTO paused VALUES(?)").run(kind);
      await post(url).expect(403);
      db.exec("DELETE FROM paused");
    }
    for (fault of ["dns", "tls", "wg", "sign", "unsigned"]) {
      const result = await post(url)
        .expect(503)
        .expect("Cache-Control", /no-store/);
      assert.equal(result.headers["content-disposition"], undefined);
      assert.doesNotMatch(result.text, /synthetic-secret|PrivateKey|plist/);
    }
    assert.ok(
      !JSON.stringify(db.prepare("SELECT * FROM audit").all()).includes(
        "synthetic-secret",
      ),
    );
    fault = "delay";
    const response = post(url).then((r) => r.status);
    await pending;
    await post(root + "revoke").expect(303);
    release();
    assert.equal(await response, 403);
    await post(url).expect(403);
  }
});
