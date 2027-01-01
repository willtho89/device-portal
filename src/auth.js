import { parseCookie, stringifySetCookie } from "cookie";
import * as oidc from "openid-client";
import { check } from "./services.js";
import { token, cookie, options } from "./session.js";

export function principal(claims, env) {
  check(
    claims?.iss === env.OIDC_ISSUER &&
      typeof claims.sub === "string" &&
      claims.sub,
  );
  return {
    owner: JSON.stringify([claims.iss, claims.sub]),
    admin: Boolean(
      env.ADMIN_GROUP?.trim() &&
      Array.isArray(claims.groups) &&
      claims.groups.includes(env.ADMIN_GROUP),
    ),
  };
}

export function registerLogin({
  site,
  app,
  sessions,
  env,
  readSecret,
  oidcFetch,
  audit,
}) {
  const minutes = env.PORTAL_SESSION_MINUTES ?? "240";
  if (!/^[1-9]\d{0,2}$/.test(minutes) || Number(minutes) > 240)
    throw Error("PORTAL_SESSION_MINUTES must be an integer from 1 to 240");
  const sessionMs = Number(minutes) * 60000;
  const callback = site + "/auth/callback";
  const flows = new Map();
  app.get("/login", async (r, s) => {
    for (const map of [flows, sessions])
      for (const [id, v] of map) if (v.until <= Date.now()) map.delete(id);
    if (flows.size >= 500) return s.sendStatus(429);
    const issuer = new URL(env.OIDC_ISSUER);
    check(issuer.protocol === "https:" && env.OIDC_CLIENT_ID);
    const config = await oidc.discovery(
      issuer,
      env.OIDC_CLIENT_ID,
      readSecret("oidc"),
      undefined,
      {
        [oidc.customFetch]: oidcFetch,
        execute: [oidc.enableNonRepudiationChecks],
      },
    );
    const verifier = oidc.randomPKCECodeVerifier(),
      state = oidc.randomState(),
      nonce = oidc.randomNonce(),
      flow = token();
    const url = oidc.buildAuthorizationUrl(config, {
      response_type: "code",
      redirect_uri: callback,
      scope: "openid profile",
      state,
      nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: "S256",
    });
    flows.set(flow, {
      config,
      verifier,
      state,
      nonce,
      until: Date.now() + 300000,
    });
    s.cookie("__Host-flow", flow, { ...options, maxAge: 300000 }).redirect(
      url.href,
    );
  });
  app.get("/auth/callback", async (r, s) => {
    const cookies = parseCookie(r.headers.cookie || "");
    const id = cookies["__Host-flow"],
      f = flows.get(id);
    flows.delete(id);
    s.clearCookie("__Host-flow", options);
    if (!f || f.until <= Date.now()) return s.sendStatus(403);
    const url = new URL(callback);
    url.search = new URL(r.originalUrl, site).search;
    const result = await oidc.authorizationCodeGrant(f.config, url, {
      pkceCodeVerifier: f.verifier,
      expectedState: f.state,
      expectedNonce: f.nonce,
      idTokenExpected: true,
    });
    const claims = result.claims();
    r.user = principal(claims, env);
    const now = Date.now();
    check(Number.isFinite(claims.exp));
    const until =
      Math.floor(Math.min(now + sessionMs, claims.exp * 1000) / 1000) * 1000;
    const maxAge = Math.floor((until - now) / 1000);
    check(maxAge > 0);
    const sid = token();
    sessions.delete(cookies[cookie]);
    sessions.set(sid, { ...r.user, csrf: token(), until });
    audit(r, "login");
    s.append(
      "Set-Cookie",
      stringifySetCookie({
        ...options,
        name: cookie,
        value: sid,
        expires: new Date(until),
        maxAge,
      }),
    ).redirect("/");
  });
}
