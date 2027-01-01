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
      assert.ok(!(await get("admin")).text.includes(root + "tls-profile"));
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
