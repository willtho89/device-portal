# Apple profiles and device management

Set `WG_HOME_SSID` to the exact home Wi-Fi name in the private, untracked environment before generating profiles. The default `HomeWiFi` is a placeholder. Use 1–32 UTF-8 bytes without control characters. The SSID appears in the authorized download instructions and local VPN payload. Reinstall after changes. A matching name does not authenticate a network.

Keep the existing `PROFILE_PREFIX` (reverse DNS), signing identity and device database. If upgrading from a private preview, set the prefix to the original namespace before the first download and compare identifiers before installing. A changed identifier can install a duplicate. Select `PROFILE_SIGNING=required` or `self-signed` with the existing protected signer. Signing off disables Apple VPN and complete downloads. No new trust root is required by the portal.

## Operator checklist

1. Sign in as the owner of an approved, ready test device. Use a non-sensitive device nickname. Downloading these profiles does not create another peer. New public profile UUIDs are saved under wg.appleProfiles on first use. Both profiles contain the same private key and PSK. Signing does not encrypt either. Keep downloads on the target device, never post them or send screenshots of key material.
2. Install the official WireGuard app before using Safari. Download and install one profile at a time in Settings, then open WireGuard. For existing profiles, download and install the updated copies to see the new names. Check Settings for WireGuard · <device name> when using the combined download. Confirm the tunnel names remain local and full. Check local disconnects on the configured home Wi-Fi and connects on other Wi-Fi and cellular if available. Verify a fresh handshake, private routes and DNS. Turn off local On Demand and disconnect local before testing full manually. Check IPv4 and IPv6 routing and DNS. Disconnect full and restore local On Demand. Check again after reboot and first unlock. Actual Apple behavior requires device acceptance.
3. Before rollback stop enrollment. Older images ignore deletion safeguards. Keep enrollment disabled until replay and retired peer checks are restored. Do not remove volumes, restore an old broker ledger or revoke an existing peer. Removing the test profiles from the device is separate from changing the portal image. New profile UUID metadata is additive.

## Switching from separate profiles

The combined file has a new profile identifier and two new VPN payload identifiers. It cannot replace two existing profiles automatically. Use a trusted network with portal access independent of the VPN. Download the combined file first. Disable local On Demand, disconnect both tunnels and remove only the two standalone WireGuard profiles in Settings. Install the combined file and open WireGuard. Expect a gap in VPN protection. Do not revoke the portal device or remove unrelated profiles. If installation fails, remove the combined profile if present, then download and reinstall each standalone profile separately. Both tunnels share one peer. Use only one at a time. Removing the combined profile removes both configurations. Validate on a test device before relying on automatic switching.

## Personal and administrative views

Everyone starts at the personal device list, including administrators. The add form starts open only for an empty list. Expand a service for downloads and instructions. A ready download does not establish that a profile was installed. Use device options and check the confirmation box to revoke access.

Administrators can switch to /admin to inspect all devices, identifiers, owners and approvals. Service settings, API keys and audit events follow the device list. The server checks the role before loading these records. Private downloads and password controls remain owner-only. Keep the existing authentication policy and forward /admin and its subpaths to the portal. The layout requires no new build flags.

## Permanent removal

Back up the portal database before testing. Run a single portal writer. Startup adds retired_requests and retired_peers for replay and peer reuse protection. No new environment variables, broker changes or build arguments are required.

1. Revoke the device separately. Resolve service errors and outstanding manual peer confirmations before deleting. WGPortal must confirm retirement. Legacy wg-easy uses verified disablement or the existing manual attestation. mTLS uses the existing revocation or verified removal evidence. DNS only stops portal downloads. Installed profiles and copies must be removed on the device.
2. Devices with HA history require completed retirement and a verified acknowledgement of the current trust export. A missing or stale acknowledgement blocks removal. Devices without HA history do not depend on that acknowledgement. Never manufacture an acknowledgement.
3. For one device, enter its exact name and check the confirmation box. For a batch, review the count and names and explicitly confirm. The personal view covers only owned devices. The administrator view covers all eligible devices. There is no bulk revocation. A changed selection or restart requires a fresh page. The API DELETE operation continues to revoke only.
4. Deletion removes device rows and associated revoked API keys in one SQLite transaction. Existing audit history stays intact. A new audit event records actor, device ID and time per deletion. Retained digests of peer names, public keys and canonical addresses prevent reuse. Only verified retired WGPortal addresses are reusable. Treat the database as sensitive because addresses may be guessable. A request digest prevents replay of the original creation form. A fresh submission may reuse the name with a new ID. This is logical deletion, not erasure of backups, SQLite history or retired records retained by external services.

## Optional complete Apple profile

The owner can POST to /devices/:id/complete with the existing session, origin and CSRF checks. Use the same download button for initial installation and updates. Confirm each installation manually in Settings. Signing must be required or self-signed. The production signer verifies the attached CMS against the configured trust material before returning it. A signature provides integrity only. Never log response bodies or cache this file. No MDM, installation tracking or automatic updates are involved.

The strict DNS generator uses the existing device tag and configured HTTPS resolver. It does not probe DNS reachability. Verify the resolver in the target network. The existing password-protected mTLS identity and approved WireGuard peer are read without provisioning. Both VPN configurations share this peer. The local tunnel retains On Demand and full remains manual. Manual imports use the existing sealed configuration and cannot prove live peer status. A failed component, pause, revoked grant or signing error prevents delivery. The HA Companion identity is excluded and must be imported separately as a .p12 in Companion.

The first eligible request stores five independent public UUIDs in completeProfile. Keep this metadata across updates. Increment completeVersion in src/apple-complete.js for template revisions. The revision in the downloaded profile name is independent of individual credential changes, the application release and Apple PayloadVersion (always 1). Preserve the signing identity and profile identifiers. Individual downloads remain available.

### Physical acceptance still required

1. On a spare iPhone and iPad install WireGuard and verify independent portal access without the target VPN, DNS or identity. Obtain the mTLS password before switching. Without a tested recovery path keep the standalone setup.
2. Download in Safari. Disable On Demand, disconnect and remove only the overlapping portal profiles or imported tunnels before confirming installation in Settings. Expect a temporary gap. Never revoke the device for migration. If installation fails, remove any partial installation and restore the individual profiles via the independent access path.
3. Check signer trust, password prompt, DNS with VPN off and on, mTLS authentication, both VPN handshakes, the home SSID exception, cellular, IPv6 and reboot. Test Companion separately.
4. Download again with the same signer and a later template revision. Confirm manually and verify replacement without duplicates or loss of access. Keep the existing complete profile during update. Test rollback to individual profiles with independent access. After revocation remove installed copies manually.
