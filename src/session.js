import { randomBytes, createHash } from "node:crypto";

export const token = () => randomBytes(32).toString("base64url");

export const digest = (s) => createHash("sha256").update(s).digest("hex");

export const cookie = "__Host-portal";

export const options = {
  secure: true,
  httpOnly: true,
  sameSite: "lax",
  path: "/",
};
