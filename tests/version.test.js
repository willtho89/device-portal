import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import request from "supertest";
import metadata from "../package.json" with { type: "json" };
import { versionLabel } from "../src/version.js";
import { notice } from "../src/ui.js";
import { fixture } from "./fixtures.js";

test("release and test labels show only the public numeric version", () => {
  assert.equal(versionLabel("0.0.2"), "v0.0.2");
  assert.equal(versionLabel("0.0.2+test"), "v0.0.2 · Testversion");
  assert.equal(
    versionLabel("10.12.3-rc.2+private-runner"),
    "v10.12.3 · Testversion",
  );
  assert.throws(() => versionLabel("internal-host"));
  assert.equal(versionLabel(), versionLabel(metadata.version));
});

test("one localized footer follows the content on every HTML page", async () => {
  const { app, get, create } = fixture();
  await create();
  const pages = [
    (await request(app).get("/").expect(200)).text,
    (await get("alice").expect(200)).text,
    (await get("admin").expect(200)).text,
    notice("Test", "Test"),
  ];
  for (const html of pages) {
    assert.equal(html.match(/<footer\b/g)?.length, 1);
    assert.ok(
      html.endsWith(
        '</main><footer aria-label="Portalversion">' +
          versionLabel() +
          "</footer></html>",
      ),
    );
  }
  const css = (await request(app).get("/style.css").expect(200)).text;
  assert.match(css, /footer\s*\{[^}]*safe-area-inset-bottom/);
  assert.match(css, /footer\s*\{[^}]*font-size: 0.875rem/);
});

test("Docker context includes version metadata, UI and Apple profile generation", () => {
  const docker = readFileSync("Dockerfile", "utf8");
  const rules = readFileSync(".dockerignore", "utf8").split("\n");
  for (const pattern of [
    "!package.json",
    "!package-lock.json",
    "!src/*.js",
    "!assets/style.css",
  ])
    assert.ok(rules.includes(pattern));
  for (const line of [
    "COPY package.json package-lock.json ./",
    "COPY src/ ./src/",
    "COPY assets/ ./assets/",
  ])
    assert.ok(docker.includes(line));
  for (const path of [
    "src/version.js",
    "src/apple-wireguard.js",
    "src/ui.js",
    "assets/style.css",
  ])
    assert.ok(readFileSync(path).length);
});
