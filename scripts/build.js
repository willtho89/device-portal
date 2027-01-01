import { execFileSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { join } from "node:path";

const files = ["eslint.config.js"];
for (const directory of ["src", "assets", "scripts", "tests"]) {
  for (const entry of readdirSync(directory, { recursive: true })) {
    if (/\.[cm]?js$/.test(entry)) files.push(join(directory, entry));
  }
}
for (const file of files.sort())
  execFileSync(process.execPath, ["--check", file], { stdio: "inherit" });
await import("../src/server.js");
console.log(
  "Checked " + files.length + " JavaScript files and loaded the application.",
);
