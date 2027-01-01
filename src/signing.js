import { spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";

function openssl(args, input) {
  const result = spawnSync("/usr/bin/openssl", args, {
    input,
    timeout: 5000,
    maxBuffer: 4 * 1024 * 1024,
    env: { LANG: "C" },
    stdio: ["pipe", "pipe", "ignore"],
  });
  if (result.status !== 0 || !result.stdout?.length)
    throw Error("Signing failed");
  return result.stdout;
}

export function profileSigner(
  mode = "off",
  directory = "/run/secrets/profile-signing",
) {
  if (!["off", "required", "self-signed"].includes(mode))
    throw Error("Invalid profile signing mode");
  return (xml) => {
    if (mode === "off") {
      // A mounted signer without an explicit mode must never silently downgrade.
      if (lstatSync(directory, { throwIfNoEntry: false }))
        throw Error("Signing mode required");
      return xml;
    }
    const key = join(directory, "signer.key");
    const leaf = join(directory, "signer.pem");
    const chain = join(directory, "intermediates.pem");
    const roots = join(directory, "roots.pem");
    const info = lstatSync(key);
    if (
      !lstatSync(directory).isDirectory() ||
      !info.isFile() ||
      info.uid !== process.getuid() ||
      (info.mode & 0o077) !== 0
    )
      throw Error("Unsafe signer permissions");
    const cert = new X509Certificate(readFileSync(leaf));
    const purposes = cert.keyUsage ?? [];
    if (
      cert.ca ||
      !purposes.length ||
      purposes.some(
        (oid) => !["1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.4"].includes(oid),
      )
    )
      throw Error("Dedicated signing certificate required");
    const self = mode === "self-signed";
    if (self && (cert.subject !== cert.issuer || !cert.verify(cert.publicKey)))
      throw Error("Expected self-signed signer");
    const input = Buffer.from(xml, "utf8");
    const cms = openssl(
      [
        "cms",
        "-sign",
        "-binary",
        "-nodetach",
        "-md",
        "sha256",
        "-nosmimecap",
        "-outform",
        "DER",
        "-signer",
        leaf,
        "-inkey",
        key,
        ...(self ? [] : ["-certfile", chain]),
      ],
      input,
    );
    const verified = openssl(
      [
        "cms",
        "-verify",
        "-binary",
        "-inform",
        "DER",
        "-purpose",
        "any",
        "-CAfile",
        self ? leaf : roots,
        "-no-CApath",
        "-no-CAstore",
      ],
      cms,
    );
    if (!verified.equals(input)) throw Error("Profile verification failed");
    return cms;
  };
}
