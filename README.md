# Device Portal

German mobile self-service for personally managed iPhones and iPads. One Authentik identity can enroll multiple devices. No MDM, device attestation, automatic installation or remote wipe. Android, macOS and Windows are out of scope. Each submission has an idempotency ID, each device has its own random service name, profile identifiers, VPN peer after explicit approval and TLS client certificate when configured. The UI shows the last observed state. A download does not prove installation.

## Getting started

Use Node.js 24, npm, Git, Bash and OpenSSL 3. From a clean checkout, run:

```sh
npm ci --include=dev --ignore-scripts
npm run check
npm audit
```

Tests use synthetic identities, temporary keys and mock upstreams. They do not need production credentials. CI also validates both Compose configurations and smoke-tests a read-only container.

## Configuration

1. Read the [deployment checklist](docs/operations.md#deployment-gate) before provisioning devices. Configure a confidential Authentik client with PKCE and an exact HTTPS callback.
2. Set `PUBLIC_URL`, `OIDC_ISSUER` and `OIDC_CLIENT_ID` in an untracked environment file. Set `SECRETS_DIR` to a protected directory outside the checkout containing the `oidc` client secret. Leave `ADMIN_GROUP` unset until administrator access is intentional.
3. Review [service contracts](docs/operations.md#service-contracts), [WireGuard approval and routing](docs/WIREGUARD.md) and [Home Assistant trust](docs/HA-TRUST.md). The optional HA overlay requires a separate vault and a verified trust consumer.

## Operation

Validate with `docker compose config --quiet` and build with `docker compose build --pull`. Run one replica behind an HTTPS proxy. Keep the existing Compose project name, local SQLite volume and profile identifiers on upgrades. Stop the service before backing up the volume. A healthy `/healthz` response checks SQLite access only.

- [Device API and audit](docs/operations.md#api-and-verification)
- [Profile signing](docs/operations.md#profile-signing) and [certificate replacement](docs/operations.md#replace-one-revoked-identity)
- [Recovery and migration](docs/operations.md#installation-specific-values-and-migration)

## Repository layout

- `src/server.js` wires middleware and routes together. Authentication, storage, lifecycle and provider integrations live in separate modules under `src/`.
- `assets/` contains the browser script and stylesheet. Only explicit public routes expose them.
- `tests/` groups tests by feature and shares synthetic fixtures.
- `scripts/` contains validation, release checks and the offline reconciliation command.

## Release

Use [v0.0.1](https://github.com/willtho89/device-portal/releases/tag/v0.0.1) for the Linux amd64 image and its verified digest. The version and latest tags point to the same image. Pin the digest for reproducibility. Ordinary pushes and pull requests only verify the project. The one-time initial release replacement requires the exact archived predecessor, matching registry digests and a verified root commit. CI never deploys to a host.

### Optional WGPortal integration

For new approvals against WGPortal v2.4.0, use the [isolated broker and cutover checklist](docs/WGPORTAL.md). Existing manual records remain manual.
