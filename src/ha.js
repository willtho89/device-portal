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
      if (h.leaf || h.leafPending) await operate(h, "retire", () => save(d));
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
    return publish() ? s.redirect(303, "/") : failure(s);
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
        if (a === "block") return s.redirect(303, "/");
      }
      if (!(await issue(r, d, a === "retry"))) return failure(s);
      return s.redirect(303, "/");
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
      d.ha.expires <= Date.now() ||
      !["password", "p12"].includes(a)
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
      audit(r, "ha.download." + a, d.id);
      if (a === "password")
        return s
          .type("application/json")
          .end(JSON.stringify({ password: data }));
      s.set({
        "Content-Type": "application/x-pkcs12",
        "Content-Disposition":
          'attachment; filename="HA-' + d.id.slice(0, 8) + '.p12"',
      });
      return s.end(data);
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
