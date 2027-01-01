import { randomUUID, randomBytes } from "node:crypto";
import { notice } from "./ui.js";
import { token, digest } from "./session.js";

export function registerAdmin({
  app,
  get,
  busy,
  paused,
  use,
  audit,
  save,
  synchronize,
  sql,
}) {
  app.use("/admin", (r, s, next) =>
    r.user.admin ? next() : s.sendStatus(403),
  );
  app.post("/admin/devices/:id/reissue-tls", async (r, s) => {
    const d = get(r.params.id);
    if (!d) return s.sendStatus(404);
    const old = d.tls.replacing ?? d.tls.remote;
    if (
      busy.has(d.id) ||
      paused("tls") ||
      d.revoking ||
      d.tls.status === "revoked" ||
      !Number.isSafeInteger(old) ||
      r.body.previous !== String(old)
    )
      return s.sendStatus(409);
    busy.add(d.id);
    try {
      if (!d.tls.replacing) {
        if (
          d.tls.pending ||
          (await use("tls", d, "confirm-revoked")) !== true
        ) {
          audit(r, "tls.reissue.denied", d.id);
          return s
            .status(409)
            .send(
              notice(
                "Keine Neuausstellung",
                "VaulTLS hat den Widerruf nicht bestätigt.",
              ),
            );
        }
        d.tls = {
          profileUUID: d.tls.profileUUID,
          identityUUID: d.tls.identityUUID,
          cn: "dp-" + randomBytes(12).toString("hex"),
          replacing: old,
          status: "error",
        };
        save(d);
        audit(r, "tls.reissue", d.id + " " + old);
      }
      await synchronize(r, d, ["tls"]);
      return s.redirect(303, "/admin");
    } finally {
      busy.delete(d.id);
    }
  });
  app.post("/admin/services/:kind", (r, s) => {
    const k = r.params.kind;
    if (
      !["wg", "tls"].includes(k) ||
      !["pause", "resume"].includes(r.body.mode)
    )
      return s.sendStatus(400);
    if (r.body.mode === "pause")
      sql("INSERT OR IGNORE INTO paused VALUES(?)").run(k);
    else sql("DELETE FROM paused WHERE kind=?").run(k);
    audit(r, r.body.mode, k);
    s.redirect(303, "/admin");
  });
  app.post("/admin/keys", (r, s) => {
    const { device, scope, days } = r.body;
    if (
      typeof device !== "string" ||
      get(device)?.revoking !== false ||
      !["read", "revoke"].includes(scope) ||
      !["1", "7", "30"].includes(days)
    )
      return s.sendStatus(400);
    const key = token(),
      id = randomUUID();
    sql("INSERT INTO keys(id,hash,device,scope,expires) VALUES(?,?,?,?,?)").run(
      id,
      digest(key),
      device,
      scope,
      Date.now() + Number(days) * 86400000,
    );
    audit(r, "issue." + scope, id + " " + device);
    s.send(notice("API-Schlüssel · nur einmal sichtbar", key));
  });
  app.post("/admin/keys/:id/revoke", (r, s) => {
    if (!sql("UPDATE keys SET revoked=1 WHERE id=?").run(r.params.id).changes)
      return s.sendStatus(404);
    audit(r, "key.revoke", r.params.id);
    s.redirect(303, "/admin");
  });
}
