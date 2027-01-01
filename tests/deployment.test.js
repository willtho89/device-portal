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
    publish.if.includes("refs/tags/v0.0.2") &&
      publish.if.includes("!github.event.forced"),
  );
  const script = publish.steps.find((step) =>
    step.run?.includes("docker push"),
  ).run;
  assert.ok(
    script.includes("Verified $IMAGE") &&
      script.indexOf("Verified $IMAGE") <
        script.indexOf("gh release create v0.0.2 --verify-tag"),
  );
  assert.ok(
    script.includes("branch=main&event=push&head_sha=") &&
      script.includes('.conclusion == "success"'),
  );
  assert.doesNotMatch(JSON.stringify(publish), /--method (DELETE|PATCH)/);
  const old = publish.env.PREVIOUS_DIGEST;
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
    );
    if (latest === old) await result;
    else await assert.rejects(result, /Unexpected registry state/);
  }
});
