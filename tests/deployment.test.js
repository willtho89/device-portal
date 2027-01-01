import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

test("Compose and workflow parse, secrets and data mounts are separate", async () => {
  const { parse } = await import("yaml");
  const { readFileSync } = await import("node:fs");
  const service = parse(readFileSync("compose.yaml", "utf8")).services.portal;
  assert.equal(service.read_only, true);
  assert.equal(service.volumes[1].read_only, true);
  assert.deepEqual(service.ports, ["127.0.0.1:8080:8080"]);
  assert.ok(
    parse(readFileSync(".github/workflows/ci.yml", "utf8")).jobs.verify,
  );
});

test("release is gated by CI and each workflow shell step parses", async () => {
  const { readFileSync } = await import("node:fs");
  const { parse } = await import("yaml");
  const { jobs } = parse(readFileSync(".github/workflows/ci.yml", "utf8"));
  assert.equal(jobs.publish.needs, "verify");
  assert.match(jobs.publish.if, /default_branch/);
  assert.match(jobs.publish.if, /event_name == 'push'/);
  for (const job of Object.values(jobs))
    for (const step of job.steps)
      if (step.run) execFileSync("bash", ["-n"], { input: step.run });
});

test("both container checks retry connection resets and validate the final response", async () => {
  const { readFileSync } = await import("node:fs");
  const { parse } = await import("yaml");
  const { jobs } = parse(readFileSync(".github/workflows/ci.yml", "utf8"));
  for (const job of [jobs.verify, jobs.publish]) {
    const script = job.steps.find((step) => step.run?.includes("/healthz")).run;
    assert.match(
      script,
      /curl --retry [1-9] --retry-all-errors .*\/healthz -o "\$RUNNER_TEMP\/health.json"/,
    );
    assert.ok(
      script.includes(`grep -F '"ok":true' "$RUNNER_TEMP/health.json"`),
    );
  }
});

test("publication stops on existing tags or inconclusive registry responses", async () => {
  const { checkTags } = await import("../scripts/registry.js");
  for (const status of [200, 401, 403, 404, 500]) {
    const responses = [
      { ok: true, json: () => ({ token: "fixture" }) },
      { status: 404 },
      { status: 404 },
      { status },
    ];
    const result = checkTags(
      async () => responses.shift(),
      "example/portal",
      "fixture",
      undefined,
      { previous: "1.2.3", version: "1.2.4" },
    );
    if (status === 404) await result;
    else await assert.rejects(result, /Unexpected registry state/);
  }
});
test("publication requires a new release tag, green main and unchanged old images", async () => {
  const { checkTags } = await import("../scripts/registry.js");
  const { readFileSync } = await import("node:fs");
  const { parse } = await import("yaml");
  const {
    jobs: { publish },
  } = parse(readFileSync(".github/workflows/ci.yml", "utf8"));
  assert.ok(
    publish.if.includes("refs/tags/v") &&
      publish.if.includes("!github.event.forced"),
  );
  const script = publish.steps.find((step) =>
    step.run?.includes("docker push"),
  ).run;
  assert.ok(
    script.includes("Verified $IMAGE") &&
      script.indexOf("Verified $IMAGE") <
        script.indexOf('gh release create "$GITHUB_REF_NAME" --verify-tag'),
  );
  assert.ok(
    script.includes("branch=main&event=push&head_sha=") &&
      script.includes('.conclusion == "success"'),
  );
  assert.doesNotMatch(JSON.stringify(publish), /--method (DELETE|PATCH)/);
  const old = publish.env.BASELINE_DIGEST;
  for (const latest of [old, "other", null]) {
    const responses = [
      { ok: true, json: () => ({ token: "fixture" }) },
      ...[old, latest].map((d) => ({
        status: d ? 200 : 404,
        headers: { get: () => d },
      })),
    ];
    responses.push({ status: 404 });
    const result = checkTags(
      async () => responses.shift(),
      "example/portal",
      "fixture",
      old,
      { previous: "1.2.3", version: "1.2.4" },
    );
    if (latest === old) await result;
    else await assert.rejects(result, /Unexpected registry state/);
  }
});

test("package metadata controls release tags, lockfile, labels and image versions", async () => {
  const { releaseVersions } = await import("../scripts/release.js");
  const { readFileSync } = await import("node:fs");
  const { version } = JSON.parse(readFileSync("package.json"));
  const lock = JSON.parse(readFileSync("package-lock.json"));
  assert.equal(lock.version, version);
  assert.equal(lock.packages[""].version, version);
  assert.equal(releaseVersions("v" + version, "v0.0.0").version, version);
  assert.deepEqual(releaseVersions("v1.10.0", "v1.9.9", "1.10.0"), {
    version: "1.10.0",
    previous: "1.9.9",
  });
  for (const tag of ["v1.2.4", "1.2.3", "v1.2.3-rc", "v1.2.3\nBAD=x"])
    assert.throws(() => releaseVersions(tag, "v1.2.2", "1.2.3"));
  for (const prev of ["v1.2.3", "v1.3.0", "v1.02.2", "v1.2.1+test"])
    assert.throws(() => releaseVersions("v1.2.3", prev, "1.2.3"));
  const workflow = readFileSync(".github/workflows/ci.yml", "utf8");
  assert.doesNotMatch(workflow, /(?<![\d.])v?\d+\.\d+\.\d+(?![\d.])/);
  for (const part of [
    "node scripts/release.js",
    "org.opencontainers.image.version=$VERSION",
    'docker push "$IMAGE:$VERSION"',
    'gh release create "$GITHUB_REF_NAME" --verify-tag',
  ])
    assert.ok(workflow.includes(part));
});

test("only owner-created stable tags matching both lock entries can publish", async () => {
  const { validateTag } = await import("../scripts/release.js");
  const { readFileSync } = await import("node:fs");
  const { parse } = await import("yaml");
  const {
    on,
    jobs: { verify, publish },
  } = parse(readFileSync(".github/workflows/ci.yml", "utf8"));
  assert.deepEqual(on.push.tags, ["v[0-9]+.[0-9]+.[0-9]+"]);
  assert.ok(
    verify.steps.some(
      (s) =>
        s.if === "github.ref_type == 'tag'" &&
        s.run.includes("node scripts/release.js"),
    ),
  );
  for (const guard of [
    "github.actor == github.repository_owner",
    "github.event.created",
    "!github.event.deleted",
    "!github.event.forced",
    "github.ref_type == 'tag'",
  ])
    assert.ok(publish.if.includes(guard));
  const version = "2.1.9",
    lock = { version, packages: { "": { version } } };
  validateTag("v" + version, version, lock);
  for (const tag of [
    "v2.1.10",
    "v2.1.9-beta",
    "v02.1.9",
    "v2.1.9/evil",
    "v2.1.9\n",
    "v2.1.9+build",
    "V2.1.9",
    "v2.1.9.1",
    "v2x1x9",
  ])
    assert.throws(() => validateTag(tag, version, lock));
  for (const invalid of [
    { ...lock, version: "2.1.8" },
    { ...lock, packages: { "": { version: "2.1.8" } } },
  ])
    assert.throws(() => validateTag("v" + version, version, invalid));
});

test("successive releases bind a unique image digest and revision to the previous tag", async () => {
  const { previousRelease } = await import("../scripts/release.js");
  for (const n of [3, 4, 5]) {
    const version = "1.0." + n,
      previous = "1.0." + (n - 1);
    const sha = String(n).repeat(40),
      digest = "sha256:" + String(n).repeat(64);
    const body =
      "Verified Linux amd64 image for both services: ghcr.io/willtho89/device-portal@" +
      digest +
      " (tags " +
      previous +
      " and latest, revision " +
      sha +
      "). No deployment is performed.";
    const legacy = body.replace(" (tags", " for both services (tags");
    const release = {
      tag_name: "v" + previous,
      body,
      draft: false,
      prerelease: false,
      author: { login: "github-actions[bot]" },
    };
    assert.equal(
      previousRelease("v" + version, { ...release, body: legacy }, version)
        .digest,
      digest,
    );
    assert.deepEqual(previousRelease("v" + version, release, version), {
      version,
      previous,
      sha,
      digest,
    });
    for (const bad of [
      { draft: true },
      { prerelease: true },
      { author: null },
      { body: body + body },
      { body: body.replace(previous, version) },
      { body: body.replace(sha, "bad") },
      { body: body.replace(digest, "missing") },
    ])
      assert.throws(() =>
        previousRelease("v" + version, { ...release, ...bad }, version),
      );
  }
});
