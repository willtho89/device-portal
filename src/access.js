import express from "express";
import { parseCookie } from "cookie";
import { page } from "./ui.js";
import { cookie, options } from "./session.js";

export function requireSession({ app, sessions, site }) {
  app.post(
    "/admin/devices/:id/wg/import",
    (r, s, next) => {
      const user = sessions.get(parseCookie(r.headers.cookie || "")[cookie]);
      if (
        !user?.admin ||
        !(user.until > Date.now()) ||
        r.get("origin") !== site
      )
        return s.sendStatus(403);
      if (!r.is("multipart/form-data")) return s.sendStatus(415);
      next();
    },
    express.raw({ type: "multipart/form-data", limit: "16kb", inflate: false }),
    async (r, s, next) => {
      try {
        const data = await new Response(r.body, {
          headers: { "Content-Type": r.get("content-type") },
        }).formData();
        const fields = Object.fromEntries(data);
        if ([...data.keys()].length !== Object.keys(fields).length)
          return s.sendStatus(400);
        r.body = fields;
      } catch {
        return s.sendStatus(400);
      }
      next();
    },
  );
  app.use(
    express.urlencoded({ extended: false, limit: "4kb", parameterLimit: 12 }),
  );
  app.use((r, s, next) => {
    r.sid = parseCookie(r.headers.cookie || "")[cookie];
    r.user = sessions.get(r.sid);
    if (!r.user || r.user.until <= Date.now())
      return r.path === "/" ? s.send(page()) : s.sendStatus(401);
    if (
      r.method === "POST" &&
      (r.get("origin") !== site || !r.body?.csrf || r.body.csrf !== r.user.csrf)
    )
      return s.sendStatus(403);
    next();
  });
  app.post("/logout", (r, s) => {
    sessions.delete(r.sid);
    s.clearCookie(cookie, options).redirect(303, "/");
  });
}
