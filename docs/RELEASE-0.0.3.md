## Device Portal 0.0.3

- Download an optional signed Apple profile for strict AdGuard DNS, mTLS and WireGuard local/full. Use the same button to update manually. Separate profiles, files and QR codes remain available.
- Import the separate Home Assistant Companion identity as a password-protected PKCS#12 file, optionally inside a ZIP. A download does not prove installation or activation. HA synchronization remains unverified without a matching acknowledgement after live verification.
- Manage personal devices separately from administration. Permanently delete individually or in confirmed batches only after revocation checks pass. Audit history and external copies remain.
- Sessions default to four hours, capped by ID token expiry. Set PORTAL_SESSION_MINUTES to 1–240 to adjust.

## Upgrade and verification

Back up SQLite consistently before startup. Use one writer. Startup adds the retired_requests and retired_peers safeguard tables and downloads add profile UUIDs. No broker protocol change. Preserve the ledger, secrets, signing identity and PROFILE_PREFIX. Set WG_HOME_SSID privately before generating profiles. Allow authenticated access to /admin for administrators. Older versions do not enforce deleted-request or retired-peer replay protection.

Read [Apple migration](https://github.com/willtho89/device-portal/blob/v0.0.3/docs/APPLE.md) and [HA verification](https://github.com/willtho89/device-portal/blob/v0.0.3/docs/HA-TRUST.md) first. Physical iPhone and iPad installation, replacement, routing, DNS, mTLS and Companion import still need validation. Keep an independent recovery path. Signing does not encrypt profiles.
