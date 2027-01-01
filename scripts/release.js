import metadata from "../package.json" with { type: "json" };
import lock from "../package-lock.json" with { type: "json" };

export function releaseVersions(tag, previousTag, version = metadata.version) {
  const stable = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
  if (tag !== "v" + version || !stable.test(tag) || !stable.test(previousTag))
    throw Error("Expected matching stable release tags");
  const previous = previousTag.slice(1);
  const old = previous.split(".").map(BigInt);
  const parts = version.split(".").map(BigInt);
  const index = parts.findIndex((part, i) => part !== old[i]);
  if (index < 0 || parts[index] < old[index])
    throw Error("Release must advance");
  return { version, previous };
}

export function validateTag(tag, version = metadata.version, manifest = lock) {
  if (
    tag !== "v" + version ||
    !/^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(tag) ||
    manifest.version !== version ||
    manifest.packages[""].version !== version
  )
    throw Error("Inconsistent tag, package or lockfile");
}

// Bind the previous image to the release emitted by this workflow. The
// initial trusted image remains pinned when migrating from the old workflow.
export function previousRelease(tag, release, version = metadata.version) {
  const versions = releaseVersions(tag, release.tag_name, version);
  const images = [
    ...release.body.matchAll(
      /ghcr\.io\/willtho89\/device-portal@(sha256:[a-f0-9]{64})(?: for both services)? \(tags ([0-9.]+) and latest, revision ([a-f0-9]{40})\)/g,
    ),
  ];
  if (
    release.author?.login !== "github-actions[bot]" ||
    release.draft !== false ||
    release.prerelease !== false ||
    images.length !== 1 ||
    images[0][2] !== versions.previous
  )
    throw Error("Unverified previous release");
  const [, digest, , sha] = images[0];
  return { ...versions, digest, sha };
}

if (import.meta.main) {
  const tag = process.env.GITHUB_REF_NAME;
  validateTag(tag);
  if (process.argv[2] === "--previous") {
    const { readFileSync } = await import("node:fs");
    const { version, previous, sha, digest } = previousRelease(
      tag,
      JSON.parse(readFileSync(0, "utf8")),
    );
    console.log("VERSION=" + version);
    console.log("PREVIOUS_VERSION=" + previous);
    console.log("PREVIOUS_SHA=" + sha);
    console.log("PREVIOUS_DIGEST=" + digest);
  }
}
