import metadata from "../package.json" with { type: "json" };

// Only expose the numeric release and a localized marker. Build identifiers,
// prerelease names and environment variables never enter the rendered page.
export function versionLabel(version = metadata.version) {
  const match = /^(\d+\.\d+\.\d+)([-+].+)?$/.exec(version);
  if (!match) throw Error("Invalid package version");
  return "v" + match[1] + (match[2] ? " · Testversion" : "");
}
