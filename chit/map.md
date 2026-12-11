# Code Map
- Node error codes are assigned in `nodes/HttpPlus/errors.ts` and documented in `docs/errors.md`.

- `credentials/HttpPlusSecrets.credentials.ts` — `HTTP+ Secrets` (`httpPlusSecrets`) n8n credential storing a flat JSON dictionary (`alias -> token`) with `redactJsonLeaves: true`.
- `nodes/HttpPlus/HttpPlus.node.ts` — `HTTP+` (`httpPlus`) n8n node supporting arbitrary HTTP/HTTPS requests, dynamic key-mapped secret injection (`Bearer`, `Header`, `Query`, `Basic Auth`, `Placeholder`), and secret redaction.
- `nodes/HttpPlus/httpPlusHelpers.ts` — Strict JSON secret dictionary parser, unresolved-mask guard, placeholder substitution (`{{secret}}`, `{{secret:key}}`), secret expansion & recursive JSON/string redaction, URL/timeout validation, and native `node:http`/`node:https` request runner with cross-origin auth stripping and scoped TLS verification.
- `test/helpers.test.ts` — Unit tests for `httpPlusHelpers.ts`.
- `test/node-integration.test.ts` — Integration tests against local HTTP and self-signed HTTPS servers plus `n8n-workflow` `NodeHelpers` checks.
- `.github/scripts/package.sh` — Builds and loads the npm tarball and portable archive using the host `n8n-workflow`.
- `.github/workflows/ci.yml` and `dev-draft.yml` — Validate changes and publish tested dev bundles as a tagless draft.
- `.github/workflows/release.yml` and `.github/releases.json` — Build and publish stable packages and record version allocations.
- `.github/workflows/trivy.yml` and `trivy-scheduled.yml` — Verify dependencies and propose npm fixes from matched scan results.
- `.github/workflows/merge-updates.yml` and `sync.yml` — Integrate vetted dependency updates into `main` and synchronize `dev`.
