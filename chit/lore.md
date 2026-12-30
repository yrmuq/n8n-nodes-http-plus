## Required Behavior

- Keep development package, node and custom credential names separate from stable names. Test drafts in an isolated n8n instance.
- Keep secret values from `HTTP+ Secrets` out of node parameters, `$json`, binary metadata, output headers, and error messages; redact all parsed secret values (plus `base64`, `encodeURIComponent`, `URLSearchParams` form-urlencoded, and `user:pass` password suffix variants for length >= 4) before returning output or throwing errors. Match values under four characters as separate words to avoid corrupting unrelated data.
- Keep `options.includeErrorBodyOnError` disabled by default; when enabled, redact all secrets from error response bodies and truncate long tails before surfacing in errors.
- Never attach nested `options.*` (`collection`) dependencies to top-level parameter `displayOptions`, because `n8n-workflow`'s `NodeHelpers.getNodeParameters` `onlySimpleTypes` pass drops dependent top-level fields.
- Strip `Authorization`, `Proxy-Authorization`, `Cookie`, and custom secret headers (`secretMode: 'header'` or headers referencing `{{secret...}}`) on cross-origin redirects to avoid forwarding credentials to a different service.
- Resolve credentials and redaction variants per item. Never recursively encode previous Basic Auth variants or replay a credential-bearing body across origins.
- Limit buffered responses to 64 MiB to bound memory use. Stream binary uploads and file downloads so larger transfers remain possible.

## External Compatibility Constraints

- Target `n8n-workflow` `>= 2.50.16` on Node.js `>= 22`, using Node built-in `node:http` / `node:https` so the portable archive needs no bundled npm dependencies.
- Keep `httpPlusSecrets.secrets` as `type: 'json'` with `typeOptions: { redactJsonLeaves: true }` and store strictly a flat JSON object (`{"alias":"token"}`), rejecting empty aliases/tokens, nested objects, and unresolved `***` / `CREDENTIAL_BLANKING_VALUE` sentinels before any HTTP request to avoid sending masked values as credentials.
- Keep `httpPlusSecrets` credential using `displayOptions.hide: { secretMode: ['none'] }` (simple top-level property) so `NodeHelpers.getNodeParameters` and `getActiveCredentialTypes` behave consistently in the n8n UI.
- Keep the npm Trusted Publisher bound to the repository’s `release.yml`. Changing its path requires updating the publisher registration on npm before publication.
