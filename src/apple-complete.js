import { randomUUID } from "node:crypto";
import { build, parse } from "plist";
import { appleWireGuard, newCombinedProfile } from "./apple-wireguard.js";
import { check, identityProfile, kinds } from "./services.js";
import { unseal } from "./wireguard.js";

// Increase this release number when the distributed profile template changes.
export const completeVersion = 1;

export function eligible(d, owner, paused) {
  return !!(
    d &&
    d.owner === owner &&
    !d.revoking &&
    kinds.every(
      (k) => d[k].status === "ready" && !d[k].pending && !paused(k),
    ) &&
    d.tag &&
    d.dns.remote === d.tag &&
    d.tls.remote &&
    !d.tls.deletedEvidence &&
    !d.tls.replacing &&
    d.wg.approved === true &&
    !d.wg.blocked &&
    d.wg.publicKey &&
    (d.wg.manual ? d.wg.envelope : d.wg.remote)
  );
}

function compose(d, dns, pfx, config, env) {
  const ids = d.completeProfile;
  const values = ["profile", "dns", "identity", "local", "full"].map(
    (key) => ids[key],
  );
  check(
    new Set(values).size === 5 &&
      values.every((id) =>
        /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(
          id,
        ),
      ),
  );
  const identifier =
    (env.PROFILE_PREFIX ?? "org.example") + ".complete." + ids.profile;
  const source = {
    ...d,
    tls: { ...d.tls, profileUUID: ids.profile, identityUUID: ids.identity },
    wg: { ...d.wg, appleProfiles: { combined: ids } },
  };
  const [resolver] = parse(dns).PayloadContent;
  check(
    resolver.PayloadType === "com.apple.dnsSettings.managed" &&
      resolver.DNSSettings.DNSProtocol === "HTTPS" &&
      resolver.DNSSettings.ServerURL.endsWith("/dns-query/" + d.tag) &&
      !resolver.DNSSettings.AllowFailover,
  );
  const [identity] = parse(identityProfile(source, pfx, env)).PayloadContent;
  const tunnels = parse(
    appleWireGuard(source, "combined", config, env).xml,
  ).PayloadContent;
  const names = ["dns", "identity", "local", "full"];
  return build({
    PayloadVersion: 1,
    PayloadType: "Configuration",
    PayloadDisplayName:
      "Komplettprofil · " + d.name + " · Version " + completeVersion,
    PayloadIdentifier: identifier,
    PayloadUUID: ids.profile,
    PayloadContent: [resolver, identity, ...tunnels].map((payload, i) => ({
      ...payload,
      PayloadUUID: ids[names[i]],
      PayloadIdentifier: identifier + "." + names[i],
    })),
  });
}

export async function downloadComplete(
  r,
  s,
  d,
  {
    appleEnabled,
    paused,
    save,
    get,
    busy,
    use,
    env,
    readSecret,
    signProfile,
    audit,
  },
) {
  const allowed = (device) => eligible(device, r.user.owner, paused);
  if (!allowed(d)) return s.sendStatus(403);
  if (!appleEnabled) return s.sendStatus(503);
  try {
    if (!d.completeProfile) {
      d.completeProfile = {
        ...newCombinedProfile(),
        dns: randomUUID(),
        identity: randomUUID(),
      };
      save(d);
    }
    // Never hold the device lock over remote reads. Revocation must be able to win.
    const snapshot = JSON.stringify(d);
    const current = () => {
      const row = get(d.id);
      return (
        !busy.has(d.id) && allowed(row) && JSON.stringify(row) === snapshot
      );
    };
    const dns = await use("dns", d, "download");
    if (!current()) return s.sendStatus(403);
    const config = d.wg.manual
      ? unseal(d, env, readSecret, "home")
      : await use("wg", d, "home");
    if (!current()) return s.sendStatus(403);
    const pfx = await use("tls", d, "download");
    if (!current()) return s.sendStatus(403);
    const signed = signProfile(compose(d, dns, pfx, config, env));
    check(Buffer.isBuffer(signed) && signed.length && signed[0] === 0x30);
    audit(r, "download.complete", d.id);
    return s
      .set({
        "Content-Type": "application/x-apple-aspen-config",
        "Content-Disposition":
          'attachment; filename="portal-' +
          d.completeProfile.profile +
          '.mobileconfig"',
      })
      .end(signed);
  } catch {
    audit(r, "download.failed.complete", d.id);
    return s
      .status(503)
      .send(
        "Komplettprofil nicht verfügbar. Bitte prüfe die Dienste oder informiere die Administration.",
      );
  }
}
