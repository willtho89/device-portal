# Deployment and operations

## Deployment gate

Run one Node 24 process with a local SQLite volume. Sessions and pending sign-ins are in memory. Restarting clears them. Multiple replicas or a network filesystem are unsafe for the current locking model. Back up the entire volume while stopped, encrypt it at rest and test restoration before onboarding. Reconcile restored records against the live services before reopening access, particularly revoked keys and certificates. Audit history and device metadata contain personal data. Restrict access and set a retention policy.

1. Set up a confidential Authentik OAuth2/OIDC provider with authorization code, S256 PKCE, asymmetric signing, and an exact redirect URI of `https://profile.example.org/auth/callback`. For another origin, set `PUBLIC_URL` and register that origin plus `/auth/callback`. Use a strict redirect match. Set `OIDC_ISSUER` to the exact HTTPS issuer including its trailing slash (typically `https://id.example/application/o/portal/`), and set `OIDC_CLIENT_ID`. Discovery, token and signing-key endpoints must be reachable over trusted TLS. Supply the client secret as a single line in the file `oidc`.
2. Restrict the Authentik application to authorized users and require MFA. Include an array of group names in the signed ID token's `groups` claim under the requested `openid profile` scopes. Set `ADMIN_GROUP` to one exact, case-sensitive group name. Omit for no admins. The account key is the issuer and subject pair, independent of email. Changing issuer or subject mapping creates a new owner. Set `PORTAL_SESSION_MINUTES` to a whole number from 1 to 240 (default and maximum 240, invalid values prevent startup). The cookie and server session expire at the earlier of the absolute limit and the signed ID token expiry, rounded down to whole seconds. Activity never extends the session. The login flow still expires after five minutes. For approximately four hours, set **Access token validity** to `hours=4` on the dedicated Authentik portal provider only. This also extends access token exposure. Verify the signed ID token lifetime after a fresh login without logging tokens. Keep MFA and authorization code lifetime unchanged. Sign-out is local. Group removal takes effect on reauthentication. Restart to invalidate all portal sessions immediately.
3. Store non-secret variables in an untracked Compose environment file. Set `SECRETS_DIR` to a dedicated host directory outside the checkout. Mount only the required secret files, owned by UID 1000, directory mode 0700 and file mode 0400. Use a secret manager or protected files. Never put secrets in Compose variables, command arguments or source. Service URLs must be HTTPS origins without a path, credentials or trailing slash. Restrict outbound access to approved services and the IdP.
4. Inspect the image and lockfile, then validate with `docker compose config --quiet` and `docker compose build --pull`. After deployment approval, start with `docker compose up -d`. Only loopback port 8080 is published. Terminate HTTPS at a trusted reverse proxy on the same host. Preserve Host, Origin and cookies. Disable caching, request/response body capture, query string logging (including callback codes), header logging and tracing of sensitive data. Limit request rates, especially sign-in and device creation. Allow time for sequential upstream calls. Keep secrets and downloaded material out of monitoring and backups of temporary files.
5. Check `/healthz` for liveness only. Before real use test login and isolation with two users and one admin, inspect each device's upstream identity, import files on a disposable device, check VPN handshake and DNS attribution, validate mTLS then revoke and verify denial at every relying service. Confirm removal of test profiles, keys and downloaded copies. Test failed upstream requests, restart, backup and recovery. No live-service test is implied by CI.

## Service contracts

**Apple DNS failover.** On iOS and iPadOS 26 or newer, the first DNS download sets [DNSSettings.AllowFailover](https://developer.apple.com/documentation/devicemanagement/dnssettings/dnssettings-data.dictionary) to the Boolean true. If AdGuard is unavailable, the device may use the system resolver, which can be unencrypted and unfiltered. This requires a working alternate system resolver. It cannot help if the system resolver depends on the same failed service. Apple controls detection and recovery. The strict download and older forms omit the optional key (default false). Use strict mode on older systems or when filter enforcement is required. Both variants retain the same device ClientID, profile and payload identifiers and UUIDs. Download and install one replacement for each existing device. No change is pushed automatically. Verify only one DNS profile remains, test a controlled outage and recovery, and check VPN DNS separately. WireGuard and mTLS stay independent.

**WireGuard.** See [device approval, encrypted manual import and dual iOS profiles](WIREGUARD.md) for deployment. The default `WG_AUTH=oauth` makes zero wg-easy requests. OAuth-only wg-easy 15.5.0 has no supported unattended peer provisioning credential in this adapter. Keep SSO enabled. Do not copy interactive cookies or use a metrics token. A future restricted provisioning broker or supported machine credentials require separate review. For an independently approved, isolated instance already supporting Basic over HTTPS, set `WG_AUTH=basic`, `WG_URL` and mount `wg` containing a JSON object with string fields `user` and `password` for a dedicated administrator. Basic cannot authenticate a TOTP account. Never weaken the primary login policy for this integration. The adapter lists clients, posts a name and null expiry, checks the returned clientId against inventory, fetches the native configuration and disables the peer on revocation. Import the .conf in WireGuard for iOS. There is no native Apple WireGuard payload in this MVP. Keep tunnel DNS and routes consistent with the DNS policy.

**DNS.** `DOH_URL` defaults to `https://adguard.example.org`. The separate Apple profile uses a random lowercase ClientID under `/dns-query/{ClientID}`. It is generated locally without AdGuard credentials or a reachability check. Confirm the trusted endpoint and path forwarding before distribution. The identifier provides attribution only. It is not authentication. Revocation blocks further downloads but cannot invalidate an installed profile or prevent public DoH access. Remove it locally. Use an authenticated gateway if individual DNS access must be revoked. VPN DNS can override system DNS.

**VaulTLS 1.5.0.** Use a dedicated, network-restricted VaulTLS instance or explicitly accept the broad administrator privilege. Configure a TLS client CA valid beyond the default one-year issuance, system-generated passwords and no automatic renewal. Set `TLS_URL`, `TLS_USER_ID` (dedicated service administrator's positive numeric ID) and `TLS_CA_ID`. Mount `tls` as JSON with string fields `user` (exact email) and `password`. A supported local service login is required. Leave the integration unconfigured if unavailable. The adapter checks the session cookie against /api/auth/me, role, ID and email, limits selection to matching CN, CA, owner, type and recorded certificate ID, validates the P12 with Node TLS and attempts logout. VaulTLS owns the private material and revocation records. Each device has a unique CN. All are held under the service account. Do not authorize using a shared account email SAN. Validate the CA, client purpose and unique identity at the gateway, enforce current CRLs and test propagation. A successful VaulTLS revocation alone cannot guarantee immediate rejection by a gateway. Keep trace logging disabled. For replacement after revocation, use the targeted procedure below.

**Credentials and retries.** Admins may pause or resume a service and inspect status, device identifiers and recent audit events. Rotate credentials by pausing, draining in-flight work, replacing the host file atomically, resuming, verifying and invalidating the old credential. Pausing also delays remote revocation. Never change service origins or CA mappings for existing devices without reconciliation. Owners alone can download their device material. Each download rechecks the remote record. SQLite stores no plaintext service credentials, private keys, certificate bundles or API keys. Manual WireGuard exports are encrypted with a separate file key. Downloads and one-time values are sensitive and delivered with no-store. Never sync them via shared storage.

Creation records intent before a remote write. Retry reconciles by the unique device tag and stored ID. A lost response with no matching record stays unresolved rather than risking duplicate issuance. Inspect the upstream inventory and logs before any manual recovery. If no creation can be proven, block the old enrollment, reconcile any later remote record and enroll a new device only after confirming absence. There is no automatic background retry. Revocation permanently blocks portal access first, invalidates the device's API keys and then attempts both remote operations. Retry outstanding work from the device card. Never assume a partial revocation stopped VPN or TLS access.

## API and verification

Admins issue a random bearer key for exactly one device and one action, valid for 1, 7 or 30 days. Copy it once to a secret manager. Only its SHA-256 digest is stored. Use the Authorization header with the Bearer scheme. A read key permits only GET /api/devices/{id}. A revoke key permits only DELETE on that resource and is invalidated on use. A 202 response means remote work remains. An owner or administrator must retry via the portal. Keys cannot download credentials, create devices or manage users. Audit timestamps are UTC.

Use Node 24 and OpenSSL. Run `npm ci --include=dev --ignore-scripts`, `npm run build`, `npm test`, `npm audit` and `npm run scan` in a Git checkout. Run `npm run check` for formatting, lint, syntax, application loading, tests and a tracked-file scan. The scanner checks tracked paths and common secret signatures only. Tests use synthetic sessions, a signed mock OIDC exchange, mocked service responses and an ephemeral OpenSSL fixture. CI additionally builds and smoke-tests the image without real secrets. The source archive omits Git history, local credentials, runtime data and dependencies.

## Primary references

- [Authentik provider](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/)
- [wg-easy 15.5.0 authentication](https://github.com/wg-easy/wg-easy/blob/v15.5.0/src/server/utils/session.ts) and [client routes](https://github.com/wg-easy/wg-easy/tree/v15.5.0/src/server/api/client)
- [VaulTLS 1.5.0 routes](https://github.com/7ritn/VaulTLS/blob/v1.5.0/backend/src/api.rs), [request types](https://github.com/7ritn/VaulTLS/blob/v1.5.0/backend/src/data/api.rs) and [numeric enums](https://github.com/7ritn/VaulTLS/blob/v1.5.0/backend/src/data/enums.rs)
- [Apple DNS payload](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.dnsSettings.managed.yaml) and [AdGuard Home ClientIDs](https://adguard-dns.io/kb/adguard-home/clients/)

## Inline certificate password

The owner can copy the password over HTTPS without revealing it. The authenticated page permits a nonce-bound, integrity-checked script and same-origin requests. A separate POST requires the original session, exact Origin, CSRF token and a custom request header. Do not log request or response bodies. No password is embedded in the page or persisted by the portal. The browser requests clipboard access during the click and resolves the text asynchronously. If denied, explicitly reveal the value and long-press it to copy manually. The portal clears revealed text after 20 seconds, on hide or on leaving the page. The OS clipboard is independent and can sync across devices. Replace its contents after use. Verify on a physical iPhone over HTTPS with both granted and denied clipboard access.

## Named mTLS profile

The separate [Apple PKCS#12 payload](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.security.pkcs12.yaml) wraps the existing encrypted VaulTLS bytes as plist data. No password, root trust, MDM or DNS payload is added. Profile and identity UUIDs are generated once per device. The device name goes into the visible title and is readable by anyone who gets the file. The certificate subject stays technical. A previously imported raw P12 is independent. Check alternate access and the exact installed identity before removing an old import. Never revoke the device just to change its profile label. Keep the P12 and inline password available as a fallback.

## Profile signing

Set `PROFILE_SIGNING=self-signed` for both DNS options and the mTLS profile. Create a dedicated leaf key on the deployment host outside the source tree. Use an empty, access-controlled directory under the existing secrets mount. Never reuse CA, reverse proxy, VPN or client keys. Example for the service UID in a new directory, without overwriting existing files:

```sh
set -eu
umask 077
mkdir "${SECRETS_DIR:?}/profile-signing"
cd "$SECRETS_DIR/profile-signing"
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -days 365 -sha256 -subj '/CN=example.org Profile Signing' \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'keyUsage=critical,digitalSignature' \
  -addext 'extendedKeyUsage=codeSigning' \
  -keyout signer.key -out signer.pem
chmod 0400 signer.key
openssl x509 -in signer.pem -noout -fingerprint -sha256 -enddate
```

The service UID (1000 in the image) must own the key and be able to read both files. Mount read-only at `/run/secrets/profile-signing` via the existing parent mount. Monitor expiration, keep the same signer across builds and plan rotation before expiry. Self-signing provides no automatic trust. Verify the signer fingerprint separately. iOS may still report an unverified profile. Never install a root or enable system trust for this feature.

For a dedicated externally issued signer use `PROFILE_SIGNING=required`, with the same leaf files plus `intermediates.pem` (public intermediate chain only) and `roots.pem` (public verification anchors, never added as payloads). The leaf must be a non-CA certificate restricted to code signing or email protection. Check Apple compatibility separately. The portal signs attached binary CMS with SHA-256 using OpenSSL and verifies the recovered content and certificate path locally. It does not check online revocation of the signer. Misconfiguration or signing failure blocks profile delivery. Legacy unsigned mode requires `PROFILE_SIGNING=off` and no signer directory. Raw P12 and WireGuard downloads stay independent. Keep logging of sensitive bodies disabled.

## Replace one revoked identity

Only an administrator may explicitly request replacement for an active device. Match the device UUID, current numeric VaulTLS certificate ID and CN in the administration view. Ensure revocation is enforced at the gateway. When the old record is still present, the portal checks its ID, CN, type, account, CA and positive revocation timestamp. Neither a missing row nor a failed API call is proof. Use the certificate replacement control on the correct card, never device revocation. A fresh random technical CN keeps the new identity separate. Update any external exact-CN allowlist after verifying the replacement. DNS ClientID, WireGuard peer and other devices are unchanged.

**Deleted certificate exception.** Only for an independently verified revocation followed by deletion. Before proceeding, verify the signed CRL with the issuing CA, issuer and validity period, and match the revoked serial to the former certificate using retained evidence. The serial is different from the numeric API ID. Record the SHA-256 of that exact CRL file. If evidence is incomplete, stop. The local command records an operator attestation, not automatic CRL validation. No HTTP endpoint accepts attestations.

1. Confirm the pre-deletion certificate ID, device UUID and audit evidence. Build the new image, stop the single portal writer and back up the offline data volume. Keep the same Compose project and volume. Do not start a parallel replica.
2. With the verified identifiers and a named operator, run once against the stopped service's existing volume:

```sh
docker compose run --rm --no-deps portal node scripts/reconcile.js \
  --verified-revoked-and-deleted "${DEVICE_UUID:?}" "${OLD_CERTIFICATE_ID:?}" \
  "${VERIFIED_CRL_SHA256:?}" "${OPERATOR:?}"
```

3. Restart the portal. Confirm the audit event and removed status. This step issues nothing. As an administrator, explicitly request replacement. A successful authenticated VaulTLS inventory must show neither the previous ID nor CN. A 500, ambiguous response or conflicting record blocks the action. If the create response is lost, use the same replacement control to reconcile the saved CN. An unknown outcome with an empty inventory does not trigger a second create.
4. Verify one new certificate, test denial of the old one and check the owner download, installation and handshake. Back up the updated database. Never roll back the database or run older software after replacement without reconciling the new CN and remote ID.

## Optional Home Assistant Cloud device trust

See [HA-TRUST.md](HA-TRUST.md) before enabling the separate Compose overlay. HA credentials are independent of every other profile. A separate verified consumer and isolated VaulTLS backend are required.

## Installation-specific values and migration

Set PUBLIC_URL, DOH_URL, PROFILE_PREFIX (reverse DNS), PROFILE_BRAND and WG_HOME_SSID in your private environment. All examples are placeholders. Before upgrading an existing deployment, preserve the original identifier prefix used before .profile and .mtls, the HTTPS origins, the display name and the exact excluded SSID. A different prefix creates different Apple profile identities. Confirm these values with a synthetic export before rollout.

A temporary HA vault outage (timeout, 408, 429 or 5xx) denies the requested download or password and leaves the current trust selection unchanged. Retry after 30 seconds. Monitor repeated ha.read.unavailable audit events and investigate ongoing outages independently. Confirmed identity failures still withdraw trust. A DELETE invalidates all device keys immediately. HTTP 202 includes pending steps, HA state when present, and whether a manual peer disable is needed. Follow up in the authenticated portal. An administrator must disable manually imported peers in wg-easy. A pending HA acknowledgement requires consumer verification, not repeated issuance.
