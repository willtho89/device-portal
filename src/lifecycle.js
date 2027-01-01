import { unseal, uniquePeer } from "./wireguard.js";
import { check, kinds } from "./services.js";

export function createLifecycle({
  busy,
  env,
  readSecret,
  save,
  audit,
  paused,
  use,
  db,
  sql,
  ha,
}) {
  async function synchronize(r, d, services = kinds) {
    busy.add(d.id);
    try {
      for (const k of services) {
        const state = d[k];
        // A lost creation response can leave a broker reservation without a remote ID.
        const reconcileReservation =
          k === "wg" &&
          state.provider === "wgportal" &&
          state.publicKey &&
          !state.remote &&
          !state.retirementVerified &&
          (d.revoking || state.blocked);
        if (state.status === "revoked" && !reconcileReservation) continue;
        const retiring = d.revoking || (k === "wg" && state.blocked);
        if (k === "wg" && state.manual) {
          if (retiring) {
            state.blocked = true;
            state.approved = false;
            delete state.envelope;
            state.status = "manual-revoke";
          } else if (!state.envelope) state.status = "manual-import";
          else {
            try {
              unseal(d, env, readSecret, "home");
              state.status = "ready";
            } catch {
              state.status = "error";
            }
          }
          save(d);
          audit(r, "wg." + state.status, d.id);
          continue;
        }
        if (k === "wg" && !retiring && !state.approved) {
          state.status = "approval";
          save(d);
          continue;
        }
        if (k === "tls" && state.deletedEvidence) {
          if (d.revoking) {
            state.status = "revoked";
            save(d);
          }
          continue;
        }
        if (
          retiring &&
          !state.pending &&
          !state.remote &&
          !reconcileReservation
        ) {
          state.status = "revoked";
          save(d);
          continue;
        }
        try {
          if (paused(k)) throw Error("paused");
          const id = await use(
            k,
            d,
            retiring ? "revoke" : "ensure",
            (remote) => {
              state.pending = true;
              if (remote) state.remote = remote;
              save(d);
            },
          );
          if (!retiring) {
            state.remote = check(id);
            if (k === "wg" && state.publicKey) uniquePeer(db, d);
            if (k === "tls" && state.replacing) {
              audit(
                r,
                "tls.replaced",
                d.id + " " + state.replacing + " -> " + id,
              );
              delete state.replacing;
            }
          }
          if (
            retiring &&
            k === "wg" &&
            state.provider === "wgportal" &&
            !state.remote
          )
            state.retirementVerified = true;
          state.pending = false;
          state.status = retiring ? "revoked" : "ready";
        } catch (e) {
          state.status = ["oauth", "missing", "access", "paused"].includes(
            e.message,
          )
            ? e.message
            : state.pending
              ? "uncertain"
              : "error";
        }
        save(d);
        audit(r, k + "." + state.status, d.id);
      }
    } finally {
      busy.delete(d.id);
    }
  }
  async function revoke(r, d) {
    busy.add(d.id);
    try {
      d.revoking = true;
      if (d.wg.manual && !d.wg.attested) {
        d.wg.blocked = true;
        d.wg.approved = false;
        delete d.wg.envelope;
        d.wg.status = "manual-revoke";
      }
      save(d);
      sql("UPDATE keys SET revoked=1 WHERE device=?").run(d.id);
      audit(r, "revoke", d.id);
      const retired = await ha.retire(r, d);
      await synchronize(r, d);
      return retired;
    } finally {
      busy.delete(d.id);
    }
  }
  return { synchronize, revoke };
}
