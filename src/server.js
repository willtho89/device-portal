import { createStore } from "./store.js";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import express from "express";
import helmet from "helmet";
import { parseCookie } from "cookie";
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { connect, secret, origin } from "./services.js";
import { notice } from "./ui.js";
import { profileSigner } from "./signing.js";
import { homeAssistant } from "./ha.js";
import { token, cookie } from "./session.js";
import { registerLogin } from "./auth.js";
import { createLifecycle } from "./lifecycle.js";
import { registerApi } from "./api.js";
import { requireSession } from "./access.js";
import { registerDevices } from "./devices.js";
import { registerWireGuardAdmin } from "./wireguard-admin.js";
import { registerAdmin } from "./admin.js";

const script = readFileSync(new URL("../assets/password.js", import.meta.url));
const integrity =
  "sha384-" + createHash("sha384").update(script).digest("base64");
export function application({
  env = process.env,
  db = new DatabaseSync("/data/portal.db"),
  use = connect(env),
  sessions = new Map(),
  readSecret = secret,
  oidcFetch = fetch,
  signProfile = profileSigner(env.PROFILE_SIGNING),
  haOptions = {},
} = {}) {
  const app = express();
  const site = origin(env.PUBLIC_URL ?? "https://profile.example.org");
  const busy = new Set();
  const { sql, audit, get, save, paused } = createStore(db);
  app.get(["/", "/admin"], (r, s, next) => {
    const sid = parseCookie(r.headers.cookie || "")[cookie];
    if (sessions.get(sid)?.until > Date.now()) s.locals.nonce = token();
    next();
  });
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'none'"],
          scriptSrc: [
            (req, res) =>
              res.locals.nonce ? "'nonce-" + res.locals.nonce + "'" : "'none'",
          ],
          connectSrc: [(req, res) => (res.locals.nonce ? "'self'" : "'none'")],
          styleSrc: ["'self'"],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
        },
      },
    }),
  );
  app.use((r, s, next) => {
    s.set("Cache-Control", "private, no-store");
    next();
  });
  app.get("/password.js", (r, s) =>
    s.type("application/javascript").send(script),
  );
  app.get("/style.css", (r, s) =>
    s.sendFile("style.css", {
      root: fileURLToPath(new URL("../assets/", import.meta.url)),
      cacheControl: false,
    }),
  );
  app.get("/healthz", (r, s) =>
    s.send({ ok: sql("SELECT 1 AS ok").get().ok === 1 }),
  );
  const haRoutes = express.Router();
  const ha = homeAssistant({
    app: haRoutes,
    db,
    env,
    busy,
    get,
    save,
    audit,
    ...haOptions,
  });
  registerLogin({ site, app, sessions, env, readSecret, oidcFetch, audit });
  const { synchronize, revoke } = createLifecycle({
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
  });
  registerApi({ app, sql, get, busy, revoke, audit, ha });
  requireSession({ app, sessions, site });
  app.use(haRoutes);
  registerDevices({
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
  });
  registerWireGuardAdmin({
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
  });
  registerAdmin({ app, get, busy, paused, use, audit, save, synchronize, sql });
  app.use((err, r, s, next) => {
    if (s.headersSent) return next(err);
    s.status(502).send(
      notice(
        "Vorgang fehlgeschlagen",
        "Bitte Dienstzugang und Gerätestatus prüfen.",
      ),
    );
  });
  return app;
}
if (import.meta.main) {
  process.umask(0o077);
  application().listen(8080);
}
