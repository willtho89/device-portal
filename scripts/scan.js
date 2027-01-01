import { execFileSync } from "node:child_process";
import { readFileSync, lstatSync } from "node:fs";

const files = execFileSync("git", ["ls-files", "-z"], { encoding: "utf8" })
  .split("\0")
  .filter(Boolean);
const blocked =
  /(^|\/)(?:secrets?|data|ha-export|ha-ack|\.env[^/]*|\.npmrc|id_rsa|id_ed25519)(\/|$)|\.(?:pem|key|p12|pfx|conf|mobileconfig|db(?:[-.].*)?|sqlite\d*(?:[-.].*)?|log|env|bak|ovpn|jks|kdbx|zip|gz|tar)$/i;
const credentials = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----|github_pat_[\w]{30,}|gh[pousr]_[\w]{32,}|(?:AKIA|ASIA)[A-Z\d]{16}/,
  /(?:PrivateKey|PresharedKey)\s*=\s*[A-Za-z0-9+/]{43}=|https?:\/\/[^\s/]+:[^\s/]+@/i,
  /(?:api[_-]?key|password|client[_-]?secret|token)["']?\s*[:=]\s*["'][A-Za-z0-9+._/=-]{20,}["']/i,
  /(?:Bearer\s+[\w.~-]{24,}|eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{10,})/i,
];
if (!files.length) throw Error("No tracked files");
for (const name of files) {
  const stat = lstatSync(name);
  const data = stat.isFile() ? readFileSync(name, "utf8") : null;
  if (
    blocked.test(name) ||
    data === null ||
    data.includes("\0") ||
    credentials.some((re) => re.test(data))
  ) {
    console.error(
      "Review sensitive or unsupported file: " + JSON.stringify(name),
    );
    process.exitCode = 1;
  }
}
console.log("Checked " + files.length + " tracked files");
