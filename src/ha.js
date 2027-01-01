import { zipSync } from "fflate";
import { digest } from "./session.js";
import { randomBytes, randomUUID } from "node:crypto";
import { haVault, VaultUnavailable } from "./ha-vault.js";
import { publisher } from "./ha-export.js";
import { notice } from "./ui.js";
import { check } from "./services.js";

export function homeAssistant({
  app,
  db,
  env,
  busy,
  get,
  save,
  audit,
  operate = haVault(env),
  directory = "/ha-export",
  ackFile = "/ha-ack/applied.json",
}) {
  const enabled = env.HA_ENABLED === "true";
  const store = publisher(db, directory, ackFile);
  const existing = db
    .prepare(
      "SELECT 1 FROM devices WHERE json_extract(doc,'$.ha') IS NOT NULL LIMIT 1",
    )
    .get();
  const configured = enabled || !!existing;
  function publish() {
    if (!configured) return true;
    try {
      return store.publish();
    } catch {
      return false;
    }
  }
  if (configured) publish();
  function status() {
    return configured ? { enabled, sync: store.status() } : null;
  }
  function changed(r, d, event) {
    d.ha.revision = randomUUID();
    save(d);
    audit(r, "ha." + event, d.id);
  }
  async function retire(r, d) {
    const h = d.ha;
    if (!h) return true;
    if (h.state === "off") return publish();
    h.state = "retiring";
    changed(r, d, "blocked");
    // Withdraw trust before any potentially slow remote operation.
    const exported = publish();
    if (!exported) audit(r, "ha.export.failed", d.id);
    try {
      if (h.ca || h.caPending || h.leaf || h.leafPending)
        await operate(h, "retire", () => save(d));
      d.ha = { state: "off" };
      changed(r, d, "retired");
      return exported;
    } catch {
      audit(r, "ha.retire.pending", d.id);
      return false;
    }
  }
  async function issue(r, d, retry) {
    if (!retry) {
      d.ha = { tag: "ha-" + randomBytes(16).toString("hex"), state: "issuing" };
      changed(r, d, "approved");
    }
    const h = d.ha;
    try {
      await operate(h, "issue", () => save(d));
      check(h.pem && h.expires > Date.now() && h.fingerprint && h.ca && h.leaf);
      h.state = "ready";
      changed(r, d, "issued");
    } catch {
      h.state = "failed";
      changed(r, d, "issue.failed");
      return false;
    }
    const ok = publish();
    if (!ok) audit(r, "ha.export.failed", d.id);
    return ok;
  }
  function failure(s) {
    return s
      .status(503)
      .send(
        notice(
          "Home Assistant – Abgleich offen",
          "Prüfe den Gerätestatus und den CA-Export. Eine frühere Freigabe kann noch aktiv sein.",
        ),
      );
  }
  app.post("/admin/ha/export", (r, s) => {
    if (!r.user.admin || !configured) return s.sendStatus(403);
    audit(r, "ha.export.retry");
    return publish() ? s.redirect(303, "/admin") : failure(s);
  });
  app.post("/admin/ha/:id/:action", async (r, s) => {
    if (!r.user.admin || !configured) return s.sendStatus(403);
    const d = get(r.params.id);
    if (!d) return s.sendStatus(404);
    const a = r.params.action,
      state = d.ha?.state ?? "off";
    if (busy.has(d.id) || r.body.revision !== (d.ha?.revision ?? "new"))
      return s.sendStatus(409);
    if (a !== "block" && (!enabled || d.revoking)) return s.sendStatus(403);
    if (
      !{
        grant: ["off"],
        replace: ["ready"],
        retry: ["failed", "issuing"],
        block: ["ready", "failed", "issuing", "retiring"],
      }[a]?.includes?.(state)
    )
      return s.sendStatus(409);
    busy.add(d.id);
    try {
      if (a === "block" || a === "replace") {
        if (!(await retire(r, d))) return failure(s);
        if (a === "block") return s.redirect(303, "/admin");
      }
      if (!(await issue(r, d, a === "retry"))) return failure(s);
      return s.redirect(303, "/admin");
    } finally {
      busy.delete(d.id);
    }
  });
  app.post("/ha/:id/:action", async (r, s) => {
    const d = get(r.params.id);
    if (!d || d.owner !== r.user.owner) return s.sendStatus(404);
    const a = r.params.action;
    if (
      !enabled ||
      d.revoking ||
      d.ha?.state !== "ready" ||
      !Number.isFinite(d.ha.expires) ||
      d.ha.expires <= Date.now() ||
      !["password", "p12", "zip"].includes(a)
    )
      return s.sendStatus(403);
    if (a === "password" && r.get("X-Portal-Request") !== "password")
      return s.sendStatus(403);
    if (busy.has(d.id)) return s.sendStatus(409);
    busy.add(d.id);
    try {
      const data = await operate(
        d.ha,
        a === "password" ? "password" : "download",
        () => save(d),
      );
      if (d.ha.expires <= Date.now()) return s.sendStatus(403);
      if (a === "password") {
        audit(r, "ha.download.password", d.id);
        return s
          .type("application/json")
          .end(JSON.stringify({ password: data }));
      }
      const stem = "HA-Companion-" + digest(d.id).slice(0, 12);
      const zip = a === "zip";
      // Package the validated encrypted bytes in memory. An archive error must
      // not invalidate an otherwise healthy Companion certificate.
      let body = data;
      if (zip) {
        try {
          body = Buffer.from(zipSync({ [stem + ".p12"]: data }, { level: 0 }));
        } catch {
          audit(r, "ha.zip.failed", d.id);
          return s.sendStatus(503);
        }
      }
      audit(r, "ha.download." + a, d.id);
      s.set({
        "Content-Type": zip ? "application/zip" : "application/octet-stream",
        "Content-Disposition":
          'attachment; filename="' + stem + (zip ? '.zip"' : '.p12"'),
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
      });
      return s.end(body);
    } catch (error) {
      if (
        error instanceof VaultUnavailable ||
        ["TimeoutError", "AbortError"].includes(error.name) ||
        (error instanceof TypeError &&
          error.cause?.code?.startsWith("UND_ERR_"))
      ) {
        audit(r, "ha.read.unavailable", d.id);
        return s
          .status(503)
          .set("Retry-After", "30")
          .send(
            notice(
              "Home Assistant vorübergehend nicht erreichbar",
              "Die Freigabe bleibt unverändert. Bitte versuche es in 30 Sekunden erneut.",
            ),
          );
      }
      d.ha.state = "failed";
      changed(r, d, "validation.failed");
      publish();
      return failure(s);
    } finally {
      busy.delete(d.id);
    }
  });
  return { status, retire, publish };
}
