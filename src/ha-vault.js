import { X509Certificate } from "node:crypto";
import { createSecureContext } from "node:tls";
import { spawn } from "node:child_process";
import { check, origin, secret } from "./services.js";

export class VaultUnavailable extends Error {}
const positive = (n) => Number.isSafeInteger(n) && n > 0;
const valid = (cert) =>
  Date.parse(cert.validFrom) <= Date.now() &&
  Date.parse(cert.validTo) > Date.now();
function single(items) {
  check(items.length <= 1);
  return items[0];
}

// Keep the P12 and password on separate anonymous pipes, never in arguments.
async function clientCertificate(pfx, password) {
  check(typeof password === "string" && password && !/[\r\n\0]/.test(password));
  createSecureContext({ pfx, passphrase: password });
  const child = spawn(
    "/usr/bin/openssl",
    ["pkcs12", "-clcerts", "-nokeys", "-passin", "fd:3"],
    {
      stdio: ["pipe", "pipe", "ignore", "pipe"],
      env: { LANG: "C" },
      timeout: 5000,
    },
  );
  const output = [];
  child.stdout.on("data", (chunk) => output.push(chunk));
  const done = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code) =>
      code === 0 ? resolve() : reject(Error("Invalid client identity")),
    );
    for (const stream of [child.stdin, child.stdio[3]])
      stream.on("error", reject);
  });
  child.stdio[3].end(password + "\n");
  child.stdin.end(pfx);
  await done;
  const pem = Buffer.concat(output).toString();
  check(pem.split("-----BEGIN CERTIFICATE-----").length === 2);
  return new X509Certificate(
    pem.slice(pem.indexOf("-----BEGIN CERTIFICATE-----")),
  );
}

export function haVault(env, read = secret, send = fetch) {
  return async function operate(h, action, save) {
    const base = origin(env.HA_VAULT_URL);
    check(base !== env.TLS_URL);
    const user = Number(env.HA_VAULT_USER_ID);
    const { user: email, password } = JSON.parse(read("ha-vault"));
    check(
      positive(user) &&
        typeof email === "string" &&
        email &&
        typeof password === "string" &&
        password,
    );
    let cookie;
    async function call(path, body) {
      let response;
      try {
        response = await send(base + "/api/" + path, {
          method: body ? "POST" : "GET",
          redirect: "error",
          signal: AbortSignal.timeout(8000),
          headers: {
            ...(cookie ? { Cookie: cookie } : {}),
            ...(body ? { "Content-Type": "application/json" } : {}),
          },
          body: body ? JSON.stringify(body) : undefined,
        });
      } catch (error) {
        if (
          error instanceof TypeError ||
          ["TimeoutError", "AbortError"].includes(error.name)
        )
          throw new VaultUnavailable();
        throw error;
      }
      if ([408, 429].includes(response.status) || response.status >= 500)
        throw new VaultUnavailable();
      check(response.ok);
      return response;
    }
    const login = await call("auth/login", { email, password });
    cookie = check(
      login.headers
        .getSetCookie()
        .map((s) => s.split(";")[0])
        .find((s) => s.startsWith("auth_token=")),
    );
    try {
      const me = await (await call("auth/me")).json();
      check(me.id === user && me.role === 1 && me.email === email);
      const path = "certificates",
        caPath = path + "/ca";
      const roots = () => call(caPath).then((r) => r.json());
      const leaves = () => call(path).then((r) => r.json());
      const caName = h.tag + "-ca";
      const findRoot = async () => {
        const all = await roots();
        const root = single(all.filter((row) => row.name.cn === caName));
        if (!root) return;
        check(
          positive(root.id) &&
            (!h.ca || root.id === h.ca) &&
            root.ca_type === 0 &&
            root.parent_id === null &&
            root.predecessor_id === null &&
            !root.revoked_at &&
            root.valid_until > Date.now(),
        );
        check(
          !all.some(
            (row) =>
              row.parent_id === root.id || row.predecessor_id === root.id,
          ),
        );
        return root;
      };
      let root = await findRoot();
      if (!root && action === "issue" && !h.ca && !h.caPending) {
        h.caPending = true;
        save();
        const id = await (
          await call(caPath, {
            ca_type: 0,
            ca_name: { cn: caName },
            parent_id: null,
            predecessor_id: null,
            validity_duration: 5,
            validity_unit: 0,
          })
        ).json();
        check(positive(id));
        h.ca = id;
        save();
        root = await findRoot();
      }
      check(root && (h.caPending || h.ca === root.id));
      h.ca = root.id;
      h.caPending = false;
      save();
      const ca = new X509Certificate(
        Buffer.from(
          await (await call(caPath + "/" + h.ca + "/download")).arrayBuffer(),
        ),
      );
      check(
        valid(ca) &&
          ca.ca &&
          ca.subject === "CN=" + caName &&
          ca.issuer === ca.subject &&
          ca.verify(ca.publicKey),
      );
      const pem = ca.toString().trim() + "\n";
      check(!h.pem || h.pem === pem);
      const findLeaf = async () => {
        const items = await leaves();
        const leaf = single(
          items.filter((item) => item.ca_id === h.ca || item.name.cn === h.tag),
        );
        if (!leaf) return;
        check(
          leaf.ca_id === h.ca &&
            leaf.name.cn === h.tag &&
            leaf.user_id === user &&
            leaf.certificate_type === 0 &&
            positive(leaf.id) &&
            (!h.leaf || leaf.id === h.leaf),
        );
        return leaf;
      };
      let leaf = await findLeaf();
      if (action === "retire") {
        if (!leaf) {
          check(!h.leafPending && !h.leaf);
          return;
        }
        if (!leaf.revoked_at) await call(path + "/" + leaf.id + "/revoke", {});
        check(positive((await findLeaf())?.revoked_at));
        return;
      }
      if (!leaf && action === "issue" && !h.leaf && !h.leafPending) {
        h.leafPending = true;
        save();
        const created = await (
          await call(path, {
            cert_name: { cn: h.tag },
            ca_id: h.ca,
            user_id: user,
            cert_type: 0,
            system_generated_password: true,
            notify_user: false,
            renew_method: 0,
          })
        ).json();
        check(positive(created.id));
        h.leaf = created.id;
        save();
        leaf = await findLeaf();
      }
      check(
        leaf &&
          (h.leafPending || h.leaf === leaf.id) &&
          !leaf.revoked_at &&
          leaf.valid_until > Date.now(),
      );
      h.leaf = leaf.id;
      h.leafPending = false;
      save();
      const url = path + "/" + h.leaf;
      const pass = await (await call(url + "/password")).json();
      const pfx = Buffer.from(
        await (await call(url + "/download")).arrayBuffer(),
      );
      const cert = await clientCertificate(pfx, pass);
      check(
        !cert.ca &&
          valid(cert) &&
          cert.subject === "CN=" + h.tag &&
          cert.issuer === ca.subject &&
          cert.verify(ca.publicKey) &&
          cert.keyUsage?.length === 1 &&
          cert.keyUsage[0] === "1.3.6.1.5.5.7.3.2",
      );
      check(!h.fingerprint || h.fingerprint === cert.fingerprint256);
      h.fingerprint = cert.fingerprint256;
      h.pem = pem;
      h.expires = Math.min(Date.parse(cert.validTo), Date.parse(ca.validTo));
      if (action === "password") return pass;
      if (action === "download") return pfx;
    } finally {
      await call("auth/logout", {}).catch(() => {});
    }
  };
}
