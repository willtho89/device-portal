import { kinds } from "./services.js";
import { digest } from "./session.js";

export function registerApi({ app, sql, get, busy, revoke, audit, ha }) {
  app.use("/api", async (r, s, next) => {
    const bearer = r
      .get("authorization")
      ?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];
    const key =
      bearer &&
      sql("SELECT * FROM keys WHERE hash=? AND revoked=0 AND expires>?").get(
        digest(bearer),
        Date.now(),
      );
    if (!key) return s.sendStatus(401);
    r.user = { owner: "key:" + key.id };
    r.key = key;
    next();
  });
  app.all("/api/devices/:id", async (r, s) => {
    if (r.key.device !== r.params.id) return s.sendStatus(404);
    const d = get(r.params.id);
    if (r.method === "DELETE" && r.key.scope === "revoke") {
      if (busy.has(d.id)) return s.sendStatus(409);
      await revoke(r, d);
    } else if (r.method !== "GET" || r.key.scope !== "read")
      return s.sendStatus(403);
    audit(r, "api." + r.method, d.id);
    const sync = d.ha ? (ha.status()?.sync ?? "unknown") : null;
    const pending = d.revoking
      ? kinds.filter((k) => d[k].status !== "revoked")
      : [];
    if (d.revoking && d.ha) {
      if (d.ha.state !== "off") pending.push("ha-retirement");
      if (sync !== "applied") pending.push("ha-sync");
    }
    s.status(pending.length ? 202 : 200).json({
      pending,
      ...(d.ha ? { ha: { state: d.ha.state, sync } } : {}),
      ...(d.revoking
        ? {
            followUp: "portal",
            manualWireGuardDisable: d.wg.status === "manual-revoke",
          }
        : {}),
      id: d.id,
      name: d.name,
      type: d.type,
      revoking: d.revoking,
      services: Object.fromEntries(kinds.map((k) => [k, d[k].status])),
    });
  });
}
