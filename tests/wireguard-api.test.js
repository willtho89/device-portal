import { policy, profile as wgProfile } from "../src/wireguard.js";
import jsQR from "jsqr";
import { PNG } from "pngjs";
import test from "node:test";
import assert from "node:assert/strict";
import { connect } from "../src/services.js";
import {
  privateValue,
  fixture,
  clientKey,
  inventory,
  network,
  native,
  grant,
  homeFile,
  config,
  read,
} from "./fixtures.js";

test("wg-easy v15.5 create, lost reply, reconciliation, config and disable", async () => {
  let rows = [],
    creates = 0;
  const send = async (url, o) => {
    assert.match(o.headers.Authorization, /^Basic /);
    assert.equal(o.redirect, "error");
    if (url.endsWith("/client") && o.method === "GET")
      return Response.json(rows);
    if (url.endsWith("/client") && o.method === "POST") {
      const body = JSON.parse(o.body);
      assert.equal(body.expiresAt, null);
      rows.push({ ...inventory, id: 42, name: body.name, enabled: true });
      creates++;
      throw Error("reply lost");
    }
    if (url.endsWith("/42/configuration")) return new Response(native);
    if (url.endsWith("/42/disable")) {
      rows[0].enabled = false;
      return Response.json({ success: true });
    }
    throw Error("unexpected path");
  };
  const { post, devices, create } = fixture(
    connect({ ...config, TLS_URL: undefined }, read, send),
  );
  await create();
  const d = devices()[0],
    root = "/devices/" + d.id + "/";
  assert.equal(creates, 0);
  await post(grant(d.id), {}, "admin").expect(303);
  assert.equal(devices()[0].wg.status, "uncertain");
  await post(root + "retry").expect(303);
  assert.equal(creates, 1);
  assert.equal(devices()[0].wg.remote, 42);
  const file = await post(root + "wg", homeFile).expect(200);
  assert.match(file.body.toString(), /\[Peer\]/);
  await post(root + "revoke").expect(303);
  assert.equal(rows[0].enabled, false);
  assert.equal(devices()[0].wg.status, "revoked");
});
test("unknown outcome with empty inventory never blindly creates again", async () => {
  let creates = 0;
  const { create, post, devices } = fixture(
    connect({ ...config, TLS_URL: undefined }, read, async (url, o) => {
      if (o.method === "GET") return Response.json([]);
      creates++;
      throw Error("timeout");
    }),
  );
  await create();
  const path = "/devices/" + devices()[0].id + "/";
  await post(grant(devices()[0].id), {}, "admin").expect(303);
  await post(path + "retry").expect(303);
  await post(path + "revoke").expect(303);
  assert.equal(creates, 1);
  assert.equal(devices()[0].wg.status, "uncertain");
});

test("wg-easy verifies returned clientId, rejects wrong remote identity and never calls OAuth-only", async () => {
  const d = { wg: { approved: true }, tag: "dp-test" };
  let rows = [],
    calls = 0;
  const send = async (url, o) => {
    calls++;
    if (o.method === "GET") return Response.json(rows);
    rows = [{ ...inventory, id: 7, name: d.tag, enabled: true }];
    return Response.json({ success: true, clientId: 7 });
  };
  await assert.rejects(connect({}, read, send)("wg", d, "ensure"), /oauth/);
  assert.equal(calls, 0);
  const use = connect(config, read, send);
  assert.equal(
    await use("wg", d, "ensure", (id) => {
      d.wg.remote = id;
    }),
    7,
  );
  rows[0].id = 9;
  await assert.rejects(use("wg", d, "download"));
});

test("one approved peer serves two owner-only files and matching local QR codes, then both are blocked", async () => {
  const rows = [];
  const started = Promise.withResolvers(),
    release = Promise.withResolvers();
  let creates = 0,
    downloads = 0,
    disabled = 0;
  const send = async (url, o) => {
    if (url.endsWith("/client") && o.method === "GET")
      return Response.json(rows);
    if (url.endsWith("/client") && o.method === "POST") {
      creates++;
      started.resolve();
      await release.promise;
      rows.push({
        ...inventory,
        id: 17,
        name: JSON.parse(o.body).name,
        enabled: true,
      });
      return Response.json({ clientId: 17 });
    }
    if (url.endsWith("/17/configuration")) {
      downloads++;
      return new Response(native);
    }
    if (url.endsWith("/17/disable")) {
      disabled++;
      rows[0].enabled = false;
      return Response.json({});
    }
    throw Error("Unexpected request");
  };
  const { create, devices, post, get, db } = fixture(
    connect({ ...config, TLS_URL: undefined }, read, send),
  );
  await create();
  const original = devices()[0],
    id = original.id,
    root = "/devices/" + id + "/",
    url = root + "wg",
    block = grant(id).replace(/grant$/, "block");
  await post(root + "retry").expect(303);
  await post(grant(id)).expect(403);
  await post(grant(id), { csrf: "bad" }, "admin").expect(403);
  await post(url, homeFile).expect(403);
  assert.equal(creates, 0);
  const first = post(grant(id), {}, "admin")
    .expect(303)
    .then((x) => x);
  await started.promise;
  try {
    await post(grant(id), {}, "admin").expect(409);
    await post(root + "retry").expect(409);
    await post(block, {}, "admin").expect(409);
    await post(url, homeFile).expect(409);
  } finally {
    release.resolve();
  }
  await first;
  await post(grant(id), {}, "admin").expect(303);
  await post(root + "retry").expect(303);
  assert.equal(creates, 1);
  assert.equal(rows[0].name, devices()[0].wg.name);
  assert.notEqual(rows[0].name, original.tag);
  const page = (await get("alice")).text;
  assert.match(page, /HomeWiFi/);
  assert.match(page, /On-Demand bei Heim wieder einschalten/);
  assert.doesNotMatch(page, /data:image|PrivateKey/);
  assert.doesNotMatch((await get("admin", "/admin")).text, /QR-Code anzeigen/);
  await post(url, {}).expect(400);
  await post(url, { ...homeFile, mode: "custom" }).expect(400);
  await post(url, { ...homeFile, format: "qr", csrf: "bad" }).expect(403);
  await post(url, homeFile).set("Origin", "null").expect(403);
  for (const format of ["file", "qr"]) {
    await post(url, { mode: "home", format }, "bob").expect(404);
    await post(url, { mode: "all", format }, "admin").expect(403);
  }
  assert.equal(downloads, 0);
  const files = [];
  for (const mode of ["home", "all"]) {
    const res = await post(url, { mode, format: "file" })
      .expect(200)
      .expect("Cache-Control", /no-store/);
    const name = (mode === "home" ? "Heim-" : "Alles-") + id.slice(0, 8);
    assert.equal(
      res.headers["content-disposition"],
      'attachment; filename="' + name + '.conf"',
    );
    const file = res.body.toString();
    files.push(file);
    const img = await post(url, { mode, format: "qr" })
      .expect(200)
      .expect("Content-Type", "image/png")
      .expect("Cache-Control", /no-store/);
    const { data, width, height } = PNG.sync.read(img.body);
    assert.ok(jsQR(new Uint8ClampedArray(data), width, height)?.data === file);
  }
  assert.ok(files[0].includes("AllowedIPs = " + network.WG_HOME_CIDRS + "\n"));
  assert.ok(files[0].includes("DNS = " + network.WG_TUNNEL_DNS + "\n"));
  assert.ok(
    files[0].replace(network.WG_HOME_CIDRS, "0.0.0.0/0, ::/0") === files[1],
  );
  assert.ok(
    !files[0].includes("203.0.113.1") && !files[0].includes("HomeWiFi"),
  );
  assert.ok(
    !JSON.stringify([
      devices(),
      db.prepare("SELECT * FROM audit").all(),
    ]).includes(privateValue),
  );
  await post(block).expect(403);
  await post(block, {}, "admin").expect(303);
  assert.equal(disabled, 1);
  await post(grant(id), {}, "admin").expect(409);
  await post(root + "retry").expect(303);
  for (const mode of ["home", "all"])
    await post(url, { mode, format: "qr" }).expect(403);
  assert.equal(downloads, 4);
  assert.equal(creates, 1);
  assert.deepEqual(devices()[0].dns, original.dns);
  assert.deepEqual(devices()[0].tls, original.tls);
  assert.equal(devices()[0].revoking, false);
});
test("reject unsafe routing, unmatched DNS, single-stack configs, foreign peers and injected directives", () => {
  for (const change of [
    { WG_HOME_CIDRS: "0.0.0.0/0" },
    { WG_HOME_CIDRS: "::/0" },
    { WG_HOME_CIDRS: "192.168.10.1/24" },
    { WG_HOME_CIDRS: "192.168.10.0/24, fd20::/64, 8.8.8.8/32" },
    { WG_TUNNEL_DNS: "192.168.77.1" },
    { WG_TUNNEL_DNS: "" },
    { WG_ENDPOINT: "bad\nvalue:443" },
    { WG_SERVER_PUBLIC_KEY: "" },
  ])
    assert.throws(() => policy({ ...network, ...change }));
  const settings = policy(network);
  for (const conf of [
    native.replace(", fd10::2/128", ""),
    native.replace("10.5.0.2", "10.5.0.3"),
    native.replace("vpn.example", "other.example"),
    native.replace(network.WG_SERVER_PUBLIC_KEY, clientKey),
    native + "\n[Peer]",
    native + "\nAllowedIPs = ::/0",
    native.replace("MTU", "PostUp"),
  ])
    assert.throws(() => wgProfile(conf, inventory, settings, "all"));
  assert.throws(() =>
    wgProfile(
      native,
      { ...inventory, publicKey: network.WG_SERVER_PUBLIC_KEY },
      settings,
      "home",
    ),
  );
});
test("reject unbound names, duplicate rows and changed keys before configuration or disable", async () => {
  const row = { ...inventory, id: 7, name: "wg-test", enabled: true };
  let rows = [row],
    other = 0;
  const use = connect(config, read, async (url, o) => {
    if (!url.endsWith("/client") || o.method !== "GET") other++;
    return Response.json(rows);
  });
  const d = { wg: { approved: true, name: row.name } };
  await assert.rejects(use("wg", d, "ensure"));
  Object.assign(d.wg, { remote: 7, publicKey: clientKey });
  for (rows of [
    [row, row],
    [row, { ...row, name: "other" }],
    [{ ...row, publicKey: network.WG_SERVER_PUBLIC_KEY }],
  ]) {
    await assert.rejects(use("wg", d, "all"));
    await assert.rejects(use("wg", d, "revoke"));
  }
  assert.equal(other, 0);
});
