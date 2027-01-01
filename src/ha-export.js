import { createHash, randomUUID, X509Certificate } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  readlinkSync,
  renameSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { check } from "./services.js";

const sha = (data) => createHash("sha256").update(data).digest("hex");
function sync(path) {
  const fd = openSync(path, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function publisher(db, directory, ackFile) {
  db.exec(
    "CREATE TABLE IF NOT EXISTS ha_publication (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER, generation TEXT, hash TEXT)",
  );
  const latest = () =>
    db.prepare("SELECT * FROM ha_publication WHERE id=1").get();
  const snapshot = () => {
    const devices = db
      .prepare("SELECT doc FROM devices ORDER BY id")
      .all()
      .map((row) => JSON.parse(row.doc));
    const active = devices.filter(
      (d) =>
        !d.revoking && d.ha?.state === "ready" && d.ha.expires > Date.now(),
    );
    const keys = new Set();
    const bundle = active
      .map(({ ha: h }) => {
        const ca = new X509Certificate(h.pem);
        const key = sha(ca.publicKey.export({ format: "der", type: "spki" }));
        check(
          ca.ca &&
            ca.subject === "CN=" + h.tag + "-ca" &&
            ca.issuer === ca.subject &&
            ca.verify(ca.publicKey) &&
            !keys.has(key),
        );
        keys.add(key);
        return ca.toString().trim() + "\n";
      })
      .join("");
    return { bundle, hash: sha(bundle), count: active.length };
  };
  function read(expected) {
    const entry = latest();
    if (!entry) return;
    const path = join(directory, entry.generation);
    check(readlinkSync(join(directory, "current")) === entry.generation);
    const manifest = JSON.parse(
      readFileSync(join(path, "manifest.json"), "utf8"),
    );
    check(
      manifest.schema === 1 &&
        manifest.count === expected.count &&
        manifest.policy ===
          (expected.count ? "require-client-cert" : "deny-all") &&
        manifest.version === entry.version &&
        manifest.generation === entry.generation &&
        manifest.sha256 === entry.hash &&
        sha(readFileSync(join(path, "ca-bundle.pem"))) === entry.hash,
    );
    return manifest;
  }
  function publish() {
    const { bundle, hash, count } = snapshot();
    let entry = latest();
    if (entry?.hash === hash) {
      try {
        if (read({ count })) return true;
      } catch {
        // Rebuild an unreadable generation below.
      }
    }
    const version = (entry?.version ?? 0) + 1;
    const generation = "v" + version + "-" + randomUUID();
    const manifest = {
      schema: 1,
      version,
      generation,
      sha256: hash,
      count,
      policy: count ? "require-client-cert" : "deny-all",
    };
    db.prepare("INSERT OR REPLACE INTO ha_publication VALUES(1,?,?,?)").run(
      version,
      generation,
      hash,
    );
    const path = join(directory, generation);
    mkdirSync(path, { mode: 0o700 });
    for (const [name, data] of [
      ["ca-bundle.pem", bundle],
      ["manifest.json", JSON.stringify(manifest) + "\n"],
    ]) {
      writeFileSync(join(path, name), data, {
        flag: "wx",
        mode: 0o600,
        flush: true,
      });
    }
    sync(path);
    const next = join(directory, ".next-" + generation);
    symlinkSync(generation, next);
    renameSync(next, join(directory, "current"));
    sync(directory);
    check(read({ count }));
    return true;
  }
  function status() {
    try {
      const expected = snapshot();
      const manifest = read(expected);
      check(manifest && expected.hash === manifest.sha256);
      try {
        const ack = JSON.parse(readFileSync(ackFile, "utf8"));
        if (
          ack.schema === 1 &&
          ack.count === manifest.count &&
          ack.generation === manifest.generation &&
          ack.version === manifest.version &&
          ack.sha256 === manifest.sha256 &&
          ack.policy === manifest.policy &&
          ack.verified === true
        )
          return "applied";
      } catch {
        // A missing or unreadable acknowledgement is pending.
      }
      return "pending";
    } catch {
      return "failed";
    }
  }
  return { publish, status };
}
