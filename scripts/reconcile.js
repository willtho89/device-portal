import { DatabaseSync } from "node:sqlite";

// Offline operator attestation only. Never infer revocation from network errors.
export function reconcile(db, args) {
  const [confirm, id, previous, crl, operator] = args;
  if (
    args.length !== 5 ||
    confirm !== "--verified-revoked-and-deleted" ||
    !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(id) ||
    !/^[1-9]\d*$/.test(previous) ||
    !Number.isSafeInteger(Number(previous)) ||
    !/^[0-9a-f]{64}$/.test(crl) ||
    !/^[a-zA-Z0-9_.@-]{1,80}$/.test(operator)
  )
    throw Error("Invalid attestation");
  db.exec("BEGIN IMMEDIATE");
  try {
    const d = JSON.parse(
      db.prepare("SELECT doc FROM devices WHERE id=?").get(id)?.doc ?? "null",
    );
    if (
      !d ||
      d.id !== id ||
      d.revoking ||
      d.tls.remote !== Number(previous) ||
      d.tls.pending ||
      d.tls.replacing ||
      d.tls.status === "revoked" ||
      d.tls.deletedEvidence
    )
      throw Error("Device or certificate mismatch");
    d.tls.deletedEvidence = { previous: d.tls.remote, crl };
    d.tls.status = "removed";
    db.prepare("UPDATE devices SET doc=? WHERE id=?").run(
      JSON.stringify(d),
      id,
    );
    db.prepare("INSERT INTO audit VALUES(datetime('now'),?,?,?)").run(
      "local:" + operator,
      "tls.revocation.attested",
      id + " " + previous + " " + crl,
    );
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
}
if (import.meta.main) {
  try {
    const db = new DatabaseSync("/data/portal.db");
    reconcile(db, process.argv.slice(2));
    db.close();
    console.log("Revocation evidence recorded. No issuance performed.");
  } catch {
    console.error(
      "Reconciliation refused. Check the evidence, identifiers and device state.",
    );
    process.exitCode = 1;
  }
}
