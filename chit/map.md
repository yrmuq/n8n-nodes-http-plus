# Code Map

- `nodes/HttpPlus/httpPlus.svg` — canvas and picker icon. n8n controls the square slot size.
- `nodes/HttpPlus/errors.ts` — carries and formats the codes assigned by the node and helpers. See `docs/errors.md` for their meanings.
- `credentials/HttpPlusSecrets.credentials.ts` — `HTTP+ Secrets` (`httpPlusSecrets`) n8n credential storing a flat JSON dictionary (`alias -> token`) with `redactJsonLeaves: true`.
- `nodes/HttpPlus/HttpPlus.node.ts` — `HTTP+` (`httpPlus`) n8n node supporting arbitrary HTTP/HTTPS requests, dynamic key-mapped secret injection (`Bearer`, `Header`, `Query`, `Basic Auth`, `Placeholder`), and secret redaction.
- `nodes/HttpPlus/httpPlusHelpers.ts` — Strict JSON secret dictionary parser, unresolved-mask guard, placeholder substitution (`{{secret}}`, `{{secret:key}}`), secret expansion & recursive JSON/string redaction, URL/timeout validation, and native `node:http`/`node:https` request runner with cross-origin auth stripping and scoped TLS verification.
- `test/helpers.test.ts` — Unit tests for `httpPlusHelpers.ts`.
- `test/node-integration.test.ts` — Integration tests against local HTTP and self-signed HTTPS servers plus `n8n-workflow` `NodeHelpers` checks.
- `.github/project.yml` — Shared CI library profile, inputs, version targets, and build/check commands.
- `.github/scripts/package.sh`, `build-bundle.sh`, and `check-package.mjs` — Build and verify the npm tarball and portable archive using the host `n8n-workflow`.
- `.github/workflows/` — calls shared checks, development builds, releases, recovery, security scans and branch sync. The shared npm builder injects the development version and names the archive. The optional `npm_recovery_run` input in `release.yml` publishes the original npm archive of the latest GitHub release without rebuilding.
