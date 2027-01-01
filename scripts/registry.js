import { releaseVersions } from "./release.js";
// Preserve the prior release and refuse to overwrite a versioned image.
export async function checkTags(
  request,
  repository,
  authorization,
  expected,
  versions,
) {
  const endpoint = "https://ghcr.io/";
  const response = await request(
    endpoint + "token?service=ghcr.io&scope=repository:" + repository + ":pull",
    {
      headers: { Authorization: authorization },
      redirect: "error",
    },
  );
  if (!response.ok)
    throw Error("Registry authentication failed: " + response.status);
  const { token } = await response.json();
  if (!token) throw Error("Missing registry token");
  for (const tag of [versions.previous, "latest", versions.version]) {
    const result = await request(
      endpoint + "v2/" + repository + "/manifests/" + tag,
      {
        method: "HEAD",
        headers: {
          Authorization: "Bearer " + token,
          Accept:
            "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json",
        },
        redirect: "error",
      },
    );
    const matches =
      expected && tag !== versions.version
        ? result.status === 200 &&
          result.headers.get("docker-content-digest") === expected
        : result.status === 404;
    if (!matches)
      throw Error(
        "Unexpected registry state for " + tag + " HTTP " + result.status,
      );
  }
}
if (import.meta.main) {
  const { GITHUB_ACTOR, GITHUB_REPOSITORY, GH_TOKEN, PREVIOUS_DIGEST } =
    process.env;
  if (!/^sha256:[0-9a-f]{64}$/.test(PREVIOUS_DIGEST))
    throw Error("Missing previous digest");
  await checkTags(
    fetch,
    GITHUB_REPOSITORY.toLowerCase(),
    "Basic " + Buffer.from(GITHUB_ACTOR + ":" + GH_TOKEN).toString("base64"),
    PREVIOUS_DIGEST,
    releaseVersions(
      process.env.GITHUB_REF_NAME,
      "v" + process.env.PREVIOUS_VERSION,
    ),
  );
}
