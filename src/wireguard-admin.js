import { seal, uniquePeer, importKey, policy } from "./wireguard.js";
import { randomBytes } from "node:crypto";
import { notice } from "./ui.js";

export function registerWireGuardAdmin({
  app,
  get,
  busy,
  save,
  audit,
  env,
  paused,
  readSecret,
  db,
  synchronize,
}) {
  app.post("/admin/devices/:id/wg/:operation", async (r, s) => {
    if (!r.user.admin) return s.sendStatus(403);
    const d = get(r.params.id);
    if (!d) return s.sendStatus(404);
    if (busy.has(d.id)) return s.sendStatus(409);
    const state = d.wg;
    if (r.params.operation === "confirm") {
      if (
        !state.manual ||
        state.status !== "manual-revoke" ||
        r.body.confirm !== state.name ||
        r.body.disabled !== "yes"
      )
        return s.sendStatus(409);
      state.status = "revoked";
      state.attested = true;
      save(d);
      audit(r, "wg.manual.attested", d.id);
      return s.redirect(303, "/admin");
    }
    if (d.revoking || state.status === "revoked") return s.sendStatus(409);
    if (r.params.operation === "import") {
      if (
        env.WG_AUTH !== "manual" ||
        !state.manual ||
        !state.approved ||
        state.blocked ||
        state.envelope ||
        state.remote ||
        state.pending ||
        paused("wg")
      )
        return s.sendStatus(409);
      const file = r.body.file;
      if (
        !(file instanceof File) ||
        file.name !== state.name + ".conf" ||
        r.body.confirm !== state.name ||
        r.body.checked !== "yes"
      )
        return s.sendStatus(400);
      busy.add(d.id);
      try {
        const source = await file.text();
        if (paused("wg")) return s.sendStatus(409);
        Object.assign(state, {
          publicKey: r.body.publicKey,
          ipv4Address: r.body.ipv4Address,
          ipv6Address: r.body.ipv6Address,
        });
        state.envelope = seal(d, source, env, readSecret);
        uniquePeer(db, d);
        state.status = "ready";
        save(d);
        audit(r, "wg.manual.import", d.id);
        return s.redirect(303, "/admin");
      } catch {
        audit(r, "wg.manual.rejected", d.id);
        return s
          .status(400)
          .send(
            notice(
              "Import abgelehnt",
              "Prüfe Zuordnung, Schlüssel, Adressen, Netzparameter und Dienstzugang.",
            ),
          );
      } finally {
        busy.delete(d.id);
      }
    }
    if (r.params.operation === "grant") {
      if (env.WG_AUTH === "manual") {
        if (state.remote || state.pending || state.approved || state.manual)
          return s.sendStatus(409);
        try {
          policy(env);
          importKey(readSecret);
        } catch {
          return s.sendStatus(503);
        }
        state.manual = true;
      } else if (state.manual) return s.sendStatus(409);
      if (state.blocked || paused("wg")) return s.sendStatus(409);
      if (!state.remote && !state.pending)
        state.name ??= "wg-" + randomBytes(12).toString("hex");
      if (state.provider === "wgportal") return s.sendStatus(409);
      if (env.WG_AUTH === "wgportal") {
        if (state.approved || state.pending || state.remote || state.publicKey)
          return s.sendStatus(409);
        state.provider = "wgportal";
      }
      state.approved = true;
    } else if (r.params.operation === "block") {
      state.approved = false;
      state.blocked = true;
    } else return s.sendStatus(404);
    state.status = "pending";
    save(d);
    audit(r, "wg." + r.params.operation, d.id);
    await synchronize(r, d, ["wg"]);
    s.redirect(303, "/admin");
  });
}
