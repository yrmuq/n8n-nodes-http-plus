# Code Map

- `credentials/HttpPlusSecrets.credentials.ts` — `HTTP+ Secrets` (`httpPlusSecrets`) n8n credential storing a flat JSON dictionary (`alias -> token`) with `redactJsonLeaves: true`.
- `nodes/HttpPlus/HttpPlus.node.ts` — `HTTP+` (`httpPlus`) n8n node supporting arbitrary HTTP/HTTPS requests, dynamic key-mapped secret injection (`Bearer`, `Header`, `Query`, `Basic Auth`, `Placeholder`), and secret redaction.
- `nodes/HttpPlus/httpPlusHelpers.ts` — Strict JSON secret dictionary parser, unresolved-mask guard, placeholder substitution (`{{secret}}`, `{{secret:key}}`), secret expansion & recursive JSON/string redaction, URL/timeout validation, and native `node:http`/`node:https` request runner with cross-origin auth stripping and scoped TLS verification.
- `test/helpers.test.ts` — Unit tests for `httpPlusHelpers.ts`.
- `test/node-integration.test.ts` — Integration tests against local HTTP and self-signed HTTPS servers plus `n8n-workflow` `NodeHelpers` checks.
- `.github/scripts/build-bundle.sh` — Builds pure-JS self-contained `n8n-nodes-http-plus.tar.gz` and `.sha256`.
- `.github/workflows/ci.yml` — Typecheck, unit/integration test suite, and `dev` draft release updates.
- `.github/workflows/deps.yml` — `main` -> `deps` sync and Dependabot auto-merge into `deps`.
- `.github/workflows/release.yml` — `dev` -> `main` stable `vX.Y.0` bump, OIDC `--provenance` npm publish, GitHub Release creation, and back-merge into `dev`.
