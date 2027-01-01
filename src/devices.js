import { qr, tunnelName, unseal } from "./wireguard.js";
import helmet from "helmet";
import { randomUUID, randomBytes } from "node:crypto";
import { kinds, identityProfile } from "./services.js";
import { home, notice } from "./ui.js";
import { digest } from "./session.js";

export function registerDevices({
  app,
  sql,
  paused,
  integrity,
  ha,
  env,
  save,
  audit,
  synchronize,
  get,
  busy,
  revoke,
  readSecret,
  use,
  signProfile,
}) {
  // Keep the Origin header on form POSTs without sending referrers off-site.
  app.get("/", helmet.referrerPolicy({ policy: "same-origin" }), (r, s) => {
    const devices = sql("SELECT doc FROM devices ORDER BY rowid DESC")
      .all()
      .map((row) => JSON.parse(row.doc))
      .filter((d) => r.user.admin || r.user.owner === d.owner);
    s.send(
      home(
        r.user,
        devices,
        r.user.admin
          ? {
              keys: sql(
                "SELECT id,device,scope,expires,revoked FROM keys ORDER BY rowid DESC",
              ).all(),
              events: sql(
                "SELECT * FROM audit ORDER BY rowid DESC LIMIT 40",
              ).all(),
              paused,
            }
          : null,
        s.locals.nonce,
        integrity,
        ha.status(),
        { ssid: env.WG_HOME_SSID, brand: env.PROFILE_BRAND },
      ),
    );
  });
  app.post("/devices", async (r, s) => {
    const { type, name, request } = r.body;
    if (
      !["iPhone", "iPad"].includes(type) ||
      typeof name !== "string" ||
      !name.trim() ||
      name.length > 60 ||
      /[\p{Cc}\p{Cs}]/u.test(name) ||
      typeof request !== "string" ||
      !/^[-a-f0-9]{36}$/.test(request)
    )
      return s.sendStatus(400);
    const idempotency = digest(JSON.stringify([r.user.owner, request]));
    if (
      sql("SELECT 1 FROM devices WHERE json_extract(doc,'$.request')=?").get(
        idempotency,
      )
    )
      return s.redirect(303, "/");
    const id = randomUUID();
    const d = {
      id,
      name: name.trim(),
      type,
      request: idempotency,
      uuid: randomUUID(),
      tag: "dp-" + randomBytes(12).toString("hex"),
      owner: r.user.owner,
      revoking: false,
      wg: { approved: false },
      dns: {},
      tls: {},
    };
    save(d);
    audit(r, "create", id);
    await synchronize(r, d);
    s.redirect(303, "/");
  });
  app.post("/devices/:id/:action", async (r, s) => {
    const d = get(r.params.id),
      a = r.params.action;
    if (!d || (!r.user.admin && d.owner !== r.user.owner))
      return s.sendStatus(404);
    if (busy.has(d.id)) return s.sendStatus(409);
    if (a === "revoke" || (a === "retry" && d.revoking)) {
      if (!(await revoke(r, d)))
        return s
          .status(503)
          .send(
            notice(
              "Gerätezugang gesperrt",
              "Die HA-Sperre ist noch offen. Bitte prüfe Export und Zertifikatswiderruf.",
            ),
          );
    } else if (a === "retry") await synchronize(r, d);
    else {
      const appleIdentity = a === "tls-profile";
      const k = a === "password" || appleIdentity ? "tls" : a;
      if (
        !kinds.includes(k) ||
        (k === "wg" &&
          (!d.wg.approved ||
            d.wg.blocked ||
            (!d.wg.remote && !d.wg.envelope) ||
            !d.wg.publicKey)) ||
        d.revoking ||
        d[k].status !== "ready" ||
        paused(k) ||
        d.owner !== r.user.owner
      )
        return s.sendStatus(403);
      if (a === "password" && r.get("X-Portal-Request") !== "password")
        return s.sendStatus(403);
      let action = a === "password" ? a : "download";
      if (k === "wg") {
        if (
          !["home", "all"].includes(r.body.mode) ||
          !["file", "qr"].includes(r.body.format)
        )
          return s.sendStatus(400);
        action = r.body.mode;
      }
      if (k === "dns") {
        // Existing forms without a mode must retain the original strict policy.
        const mode = r.body.mode ?? "strict";
        if (!["strict", "failover"].includes(mode)) return s.sendStatus(400);
        if (mode === "failover") action = "failover";
      }
      const independent = k === "wg" && d.wg.provider === "wgportal";
      if (!independent) busy.add(d.id);
      try {
        let data =
          k === "wg" && d.wg.manual
            ? unseal(d, env, readSecret, action)
            : await use(k, d, action);
        if (k === "wg") {
          const image = r.body.format === "qr";
          const bytes = image ? await qr(data) : data;
          const current = get(d.id);
          if (
            independent &&
            (!current ||
              current.revoking ||
              current.wg.blocked ||
              !current.wg.approved ||
              current.wg.status !== "ready" ||
              current.wg.remote !== d.wg.publicKey ||
              current.owner !== r.user.owner)
          )
            return s.sendStatus(403);
          if (paused("wg")) return s.sendStatus(403);
          audit(r, "download.wg." + action + "." + r.body.format, d.id);
          s.set({
            "Content-Type": image ? "image/png" : "application/octet-stream",
            "Content-Disposition":
              (image ? "inline" : "attachment") +
              '; filename="' +
              tunnelName(d.id, action) +
              (image ? '.png"' : '.conf"'),
          });
          return s.end(bytes);
        }
        if (appleIdentity) {
          // Also support existing enrollments without issuing a new certificate.
          const firstDownload = !d.tls.profileUUID || !d.tls.identityUUID;
          d.tls.profileUUID ??= randomUUID();
          d.tls.identityUUID ??= randomUUID();
          data = identityProfile(d, data, env);
          if (firstDownload) save(d);
        }
        if (appleIdentity || k === "dns") {
          try {
            data = signProfile(data);
          } catch {
            audit(r, "signing.failed." + a, d.id);
            return s
              .status(503)
              .send(
                notice(
                  "Signatur fehlgeschlagen",
                  "Das Profil wurde nicht ausgegeben. Bitte informiere die Administration.",
                ),
              );
          }
        }
        audit(
          r,
          action === "failover" ? "download.dns.failover" : "download." + a,
          d.id,
        );
        if (a === "password")
          return s
            .type("application/json")
            .end(JSON.stringify({ password: data }));
        const [ext, mime] =
          appleIdentity || k === "dns"
            ? ["mobileconfig", "application/x-apple-aspen-config"]
            : ["p12", "application/x-pkcs12"];
        const filename = appleIdentity ? "portal-mtls-" : "dp";
        s.set({
          "Content-Type": mime,
          "Content-Disposition":
            'attachment; filename="' +
            filename +
            d.id.slice(0, 8) +
            "." +
            ext +
            '"',
        });
        return s.end(data);
      } catch (e) {
        d[k].status = ["oauth", "missing", "access"].includes(e.message)
          ? e.message
          : "error";
        if (!independent) save(d);
        audit(r, "download.failed." + k, d.id);
        throw e;
      } finally {
        if (!independent) busy.delete(d.id);
      }
    }
    s.redirect(303, "/");
  });
}
