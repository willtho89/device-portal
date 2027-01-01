# WireGuard deployment and acceptance

Run exactly one Node 24 process with local SQLite. Device creation and ordinary retries do not grant VPN access. Use a separate admin action on the verified owner's device. Never issue a real export for a test. Keep DNS, mTLS and HA enrollment independent.

## OIDC-only wg-easy 15.5.0

Keep OIDC and MFA enabled. The [authentication code](https://github.com/wg-easy/wg-easy/blob/v15.5.0/src/server/utils/session.ts) accepts a session or Basic, rejects Basic when password authentication is disabled or TOTP is enabled, and provides no scoped provisioning token. The [client role](https://github.com/wg-easy/wg-easy/blob/v15.5.0/src/shared/utils/permissions.ts) cannot [create clients](https://github.com/wg-easy/wg-easy/blob/v15.5.0/src/server/api/client/index.post.ts). HTTPS isolation alone supplies no identity. Do not copy sessions, use personal tokens, edit the database or weaken authentication.

The following candidate values were checked with synthetic data only. Verify routes, server key, dual-stack peer addresses, NAT, firewall, return routes and DNS from an isolated test client before rollout. Set these in the untracked Compose environment and add WG_SERVER_PUBLIC_KEY from the trusted wg-easy interface, independently of any uploaded file.

```dotenv
WG_AUTH=manual
WG_ENDPOINT=vpn.example.org:51820
WG_MTU=1420
WG_HOME_CIDRS=192.168.77.0/24,10.71.0.0/24
WG_TUNNEL_DNS=192.168.77.1
```

This candidate uses router DNS. For direct AdGuard use WG_TUNNEL_DNS=10.71.42.53 and append ,10.71.42.53/32 to WG_HOME_CIDRS after verifying UDP and TCP port 53. Use only confirmed private networks or IPv6 ULAs. The tunnel resolver handles general DNS even in split mode. Check interactions with installed Apple encrypted DNS profiles. Client routing is not access control. Enforce access on the server.

1. Back up the stopped portal volume securely. Keep WG_URL and Basic credentials unset in manual mode. Generate 32 random bytes with a secret manager, store standard padded base64 as a single line in the separate file wg-import-key in SECRETS_DIR, UID 1000 and mode 0400. Never print it. Back it up separately. A lost key prevents recovery. Do not replace it without a tested offline re-encryption plan or revocation and new enrollment. Disable core dumps, body capture, caching, proxy disk spooling and unencrypted swap. The admin upload needs HTTPS and up to 16 KiB in memory. Keep client exports out of synced folders and backups.
2. Follow the existing deployment and HA overlay instructions. Verify the archive checksum, Compose configuration, build, health and login before allowing grants. Reconcile all existing automatic peers, including pending writes, before switching modes. Unbound legacy records can prevent imports. Never switch modes to repair a failed issuance.
3. Check issuer, subject, device UUID and intended physical device with the owner. Approve only that device. The portal reserves a unique name. In the authenticated wg-easy UI search for that exact name before every action. Create one new peer only if absent. Stop on duplicates or uncertain ownership. For an existing reservation check the original entry. Never assign a peer used elsewhere. The portal cannot inspect the external inventory in manual mode.
4. Independently copy the peer name, public **client** key and both interface IPs without prefixes from the trusted inventory. Upload its unchanged single native .conf under the exact exported name. No archives, hooks or Amnezia extensions. The portal verifies the private/public key pair, endpoint, server key, expected MTU when set and both IPs. It rejects reuse of a known key or address, even after revocation. A filename alone cannot prove ownership. The administrator must independently confirm the mapping. The portal stores AES-256-GCM ciphertext bound to owner, device, name, public key and addresses. Only public inventory metadata remains readable. Remove temporary copies, including trash. Never send the export through chat.
5. The owner can download each variant or explicitly request a local QR image. Both carry the same secrets. Install on one device only. Access is session-, owner-, Origin- and CSRF-checked. No automatic inventory refresh is possible in manual mode. Block stale exports before upstream key or address changes. If a request returns 409 during another operation, repeat after it finishes and verify the resulting status.
6. Blocking VPN alone permanently stops both downloads and removes the active encrypted export. Device revocation also blocks other services. In manual mode the peer can still connect until an administrator disables it in wg-easy. Check the unique peer and verify handshake denial, then enter its exact name and attest the result in the portal. This records a human check only. Pending revocation survives retries and restarts. Keep backups encrypted and reconcile revocations before any restore. Roll back by stopping access and reconciling upstream peers before restoring a matching code and database snapshot. Older software does not enforce these approvals.

## iOS acceptance

The [WireGuard importer](https://git.zx2c4.com/wireguard-apple/tree/Sources/Shared/Model/TunnelConfiguration+WgQuickConfig.swift) has no SSID or On-Demand fields. The [tunnel manager](https://git.zx2c4.com/wireguard-apple/tree/Sources/WireGuardApp/Tunnel/TunnelsManager.swift) defaults to off and can disable the previous tunnel's On-Demand setting during switching. Configure [On-Demand rules](https://git.zx2c4.com/wireguard-apple/tree/Sources/WireGuardApp/Tunnel/ActivateOnDemandOption.swift) after importing both tunnels. Use the German steps on the device card.

Test cellular, another Wi-Fi network and the exact excluded SSID HomeWiFi. Verify home networks and DNS traverse Heim while public IPv4 stays direct. Disable Heim On-Demand and disconnect before manually enabling Alles. Verify both default routes, VPN IPv4 egress and DNS. Without upstream IPv6, public IPv6 must fail inside the tunnel. Verify no native IPv6 egress on an IPv6-capable access network. Both variants require an assigned IPv6 tunnel address. Do not invent one or remove ::/0. Check OS exceptions, reconnects and handovers on a physical device. This is not an always-on kill switch. Disconnect Alles and explicitly restore Heim On-Demand. An SSID is not proof of network identity.

## Automation boundary

WG_AUTH=oauth remains inert by default. WG_AUTH=basic retains the previous isolated, separately approved machine-account option with the same network settings, WG_URL and wg secret described in README. It is unsuitable for the current OIDC-only instance. Remote identity is checked before download. Never run multiple portal workers.

For future unattended issuance require an upstream-supported scoped service identity or a separately reviewed provisioning service on an isolated WireGuard interface with its own address pool. Use mutual TLS, allow only create-or-get by a persistent device ID, owner-bound export and disable. Enforce unique device and key constraints, atomic reservations, idempotency, rate limits, audit without secrets and reconciliation after lost writes. Prefer a server-side integration that accepts only client public keys. Test duplicate requests, cross-owner denial and actual revocation before activation. A proxy forwarding personal credentials cannot satisfy these requirements. No such service is included.
