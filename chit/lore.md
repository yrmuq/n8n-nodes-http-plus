# Lore

## Required Behavior

- Keep secret values from `HTTP+ Secrets` out of node parameters, `$json`, binary metadata, output headers, and error messages; redact all parsed secret values (plus `base64`, `encodeURIComponent`, `URLSearchParams` form-urlencoded, and `user:pass` password suffix variants for length >= 4) before returning output or throwing errors.
- Keep `options.includeErrorBodyOnError` disabled by default; when enabled, redact all secrets from error response bodies and truncate long tails before surfacing in errors.
- Never attach nested `options.*` (`collection`) dependencies to top-level parameter `displayOptions`, because `n8n-workflow`'s `NodeHelpers.getNodeParameters` `onlySimpleTypes` pass drops dependent top-level fields.
- Strip `Authorization`, `Proxy-Authorization`, `Cookie`, and custom secret headers (`secretMode: 'header'` or headers referencing `{{secret...}}`) when following HTTP redirects to a different origin (`protocol + host + port`).
- Enforce a 64 MiB cap on buffered responses while streaming binary uploads (`getBinaryStream`) and `responseFormat: 'file'` downloads.

## External Compatibility Constraints

- Target `n8n-workflow` `>= 1.0.0` on Node.js `>= 22`, using Node built-in `node:http` / `node:https` with zero runtime npm dependencies.
- Keep `httpPlusSecrets.secrets` as `type: 'json'` with `typeOptions: { redactJsonLeaves: true }` and store strictly a flat JSON object (`{"alias":"token"}`), rejecting empty aliases/tokens, nested objects, and unresolved `***` / `CREDENTIAL_BLANKING_VALUE` sentinels before any HTTP request is made.
- Keep `httpPlusSecrets` credential using `displayOptions.hide: { secretMode: ['none'] }` (simple top-level property) so `NodeHelpers.getNodeParameters` and `getActiveCredentialTypes` behave consistently in the n8n UI.
- Keep the npm Trusted Publisher bound to the repository’s `release.yml`. Changing its path requires updating the publisher registration on npm before publication.
