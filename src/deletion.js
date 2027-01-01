import { peerBindings } from "./wireguard.js";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
// Deletion never starts a revocation. Keep evidence and retry handles until
// the provider-specific lifecycle has completed, including legacy imports.
export function deletionBlocker(d, sync) {
  if (d.revoking !== true)
    return "Widerrufe zuerst unter Geräteoptionen den Zugang. Warte, bis alle Sperren bestätigt sind.";
  if (d.wg?.manual && d.wg.attested !== true)
    return "WireGuard ist noch offen. Die Verwaltung muss den Peer in wg-easy deaktivieren und die Prüfung bestätigen.";
  for (const [kind, label] of [
    ["wg", "WireGuard"],
    ["tls", "mTLS"],
    ["dns", "DNS"],
  ]) {
    const state = d[kind];
    if (state?.status === "paused")
      return (
        label +
        " ist pausiert. In der Verwaltung den Dienst fortsetzen und den Widerruf erneut prüfen."
      );
    if (state?.status !== "revoked" || state.pending)
      return (
        label +
        " ist noch nicht bestätigt. Dienstzugang und Zuordnung prüfen und „Status prüfen und erneut versuchen“ wählen."
      );
  }
  if (
    d.wg.envelope ||
    (!d.wg.manual &&
      d.wg.publicKey &&
      !d.wg.remote &&
      !(d.wg.provider === "wgportal" && d.wg.retirementVerified === true)) ||
    (d.wg.provider === "wgportal" &&
      d.wg.remote &&
      d.wg.remote !== d.wg.publicKey)
  )
    return "WireGuard-Zuordnung unklar. Die Verwaltung muss Peer und Sperrstatus prüfen.";
  if (
    d.tls.deletedEvidence &&
    (d.tls.deletedEvidence.previous !== d.tls.remote ||
      !/^[a-f0-9]{64}$/.test(d.tls.deletedEvidence.crl))
  )
    return "mTLS-Nachweis unvollständig. Die Verwaltung muss den Zertifikatswiderruf prüfen.";
  if (d.ha) {
    if (d.ha.state !== "off" || d.ha.caPending || d.ha.leafPending || d.ha.leaf)
      return "Home Assistant ist noch offen. VaulTLS prüfen und den Widerruf erneut versuchen.";
    if (sync !== "applied")
      return sync === "failed"
        ? "HA-Export fehlgeschlagen. In der Verwaltung den Export erneut bereitstellen und bestätigen lassen."
        : "HA-Bestätigung fehlt. Die Verwaltung muss den aktuellen Vertrauensstand bei Home Assistant anwenden und die Bestätigung prüfen.";
  }
  return "";
}

export function registerDeletion({ app, sql, get, ha, busy, audit, notice }) {
  const secret = randomBytes(32);
  const list = (user, management) => {
    const devices = sql("SELECT id,doc FROM devices ORDER BY rowid DESC")
      .all()
      .map((row) => {
        const device = JSON.parse(row.doc);
        if (device.id !== row.id) throw Error("Device identity mismatch");
        return device;
      })
      .filter((d) => management || d.owner === user.owner);
    return devices;
  };
  const describe = (devices, user, management, sync) => {
    const live = new Set(
      sql("SELECT DISTINCT device FROM keys WHERE revoked IS NOT 1")
        .all()
        .map((row) => row.device),
    );
    const blockers = new Map();
    const eligible = devices.filter((d) => {
      const reason = busy.has(d.id)
        ? "Ein Vorgang läuft noch. Prüfe den Status anschließend erneut."
        : deletionBlocker(d, sync) ||
          (live.has(d.id)
            ? "API-Schlüssel noch nicht gesperrt. Die Verwaltung muss die Schlüssel unter „API-Schlüssel“ sperren."
            : "");
      blockers.set(d.id, reason);
      return !reason;
    });
    // Bind the exact displayed records to this session and view. No client ID list.
    const selection = createHmac("sha256", secret)
      .update(JSON.stringify([user.owner, user.csrf, management, eligible]))
      .digest("hex");
    return { eligible, selection, blockers };
  };
  function erase(r, d) {
    for (const hash of peerBindings(d.wg))
      sql("INSERT OR IGNORE INTO retired_peers(hash) VALUES(?)").run(hash);
    sql("DELETE FROM keys WHERE device=?").run(d.id);
    if (sql("DELETE FROM devices WHERE id=?").run(d.id).changes !== 1)
      throw Error("Stale device");
    if (/^[a-f0-9]{64}$/.test(d.request))
      sql("INSERT OR IGNORE INTO retired_requests(hash) VALUES(?)").run(
        d.request,
      );
    audit(r, "device.deleted", d.id);
  }
  const remove = (management, bulk) => (r, s) => {
    const back = management ? "/admin" : "/";
    const reject = (message, code = 409) =>
      s.status(code).send(notice("Nichts gelöscht", message, back));
    if (management && !r.user.admin) return s.sendStatus(403);
    let transaction = false;
    try {
      sql("BEGIN IMMEDIATE").run();
      transaction = true;
      const cancel = (msg, code) => {
        sql("ROLLBACK").run();
        transaction = false;
        return reject(msg, code);
      };
      const d = bulk ? null : get(r.params.id);
      if (
        !bulk &&
        (!d ||
          d.id !== r.params.id ||
          (!management && d.owner !== r.user.owner))
      )
        return cancel("Gerät nicht gefunden.", 404);
      if (
        r.body.permanent !== "yes" ||
        (!bulk && (!d.name || r.body.confirm !== d.name))
      )
        return cancel(
          bulk
            ? "Bestätige die angezeigte Auswahl."
            : "Gib den Gerätenamen exakt ein und bestätige die endgültige Löschung.",
          400,
        );
      const devices = bulk ? list(r.user, management) : [d];
      const { eligible, blockers, selection } = describe(
        devices,
        r.user,
        management,
        devices.some((item) => item.ha) ? ha.status()?.sync : null,
      );
      if (bulk) {
        if (!eligible.length)
          return cancel(
            "Keine vollständig widerrufenen Geräte zum Löschen vorhanden.",
          );
        const value = r.body.selection;
        if (
          Object.keys(r.body).some(
            (k) => !["csrf", "selection", "permanent"].includes(k),
          ) ||
          typeof value !== "string" ||
          !/^[a-f0-9]{64}$/.test(value) ||
          !timingSafeEqual(Buffer.from(value), Buffer.from(selection))
        )
          return cancel(
            "Die Auswahl ist ungültig oder hat sich geändert. Lade die Seite neu und prüfe die Gerätenamen.",
          );
      } else if (!eligible.length) return cancel(blockers.get(d.id));
      for (const item of eligible) erase(r, item);
      sql("COMMIT").run();
      transaction = false;
    } catch {
      if (transaction) sql("ROLLBACK").run();
      return reject(
        "Löschen fehlgeschlagen. Datenbank prüfen und erneut versuchen.",
        503,
      );
    }
    return s.redirect(303, back);
  };
  for (const [base, management] of [
    ["/devices", false],
    ["/admin/devices", true],
  ]) {
    app.post(base + "/:id/delete", remove(management, false));
    app.post(base + "/delete-retired", remove(management, true));
  }
  return { list, describe };
}
