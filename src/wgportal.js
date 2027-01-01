import { digest } from "./session.js";
import { request } from "node:http";
import { check } from "./services.js";
import { policy, profile } from "./wireguard.js";

export const socketPath = "/app/ipc/wg.sock";

export function rpc(message, token, path = socketPath) {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath: path,
        path: "/peer",
        method: "POST",
        headers: {
          authorization: "Bearer " + token,
          "content-type": "application/json",
        },
        signal: AbortSignal.timeout(30000),
      },
      async (res) => {
        try {
          check(res.statusCode === 200);
          let data = "";
          for await (const chunk of res) {
            data += chunk;
            check(data.length < 16384);
          }
          resolve(JSON.parse(data));
        } catch {
          res.destroy();
          reject(Error("Broker unavailable"));
        }
      },
    );
    req.on("error", reject);
    req.end(JSON.stringify(message));
  });
}

export async function managed(env, read, d, action, mark, call = rpc) {
  const w = d.wg;
  check(typeof d.owner === "string" && d.owner.length);
  const owner = digest(JSON.stringify([d.id, d.owner]));
  check(env.WG_AUTH === "wgportal" && w.provider === "wgportal" && !w.manual);
  const send = async (op) => {
    const result = await call(
      { op, owner, id: d.id, name: w.name, key: w.publicKey ?? null },
      read("wg-broker"),
    );
    check(
      result.owner === owner &&
        result.id === d.id &&
        result.name === w.name &&
        result.op === op,
    );
    return result;
  };
  if (w.remote) check(w.remote === w.publicKey);
  if (action === "revoke") {
    const result = await send("revoke");
    check(result.removed === true && result.key === (w.publicKey ?? null));
    return;
  }
  check(w.approved && !w.blocked && !d.revoking);
  const settings = policy(env);
  if (!w.publicKey) {
    check(action === "ensure" && !w.remote);
    mark();
    const row = await send("reserve");
    check(/^[A-Za-z0-9+/]{43}=$/.test(row.key));
    w.publicKey = row.key;
    // Commit the identifier before the broker is allowed to create anything.
    mark();
  }
  const row = await send(action === "ensure" ? "ensure" : "download");
  check(
    row.key === w.publicKey &&
      row.server === settings.server &&
      row.endpoint === settings.endpoint,
  );
  for (const field of ["ipv4Address", "ipv6Address"]) {
    if (w[field]) check(w[field] === row[field]);
    else w[field] = row[field];
  }
  if (action === "ensure") return row.key;
  return profile(row.source, w, settings, action);
}
