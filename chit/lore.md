# Lore

## Required Behavior

- Keep secret values from `HTTP+ Secrets` out of node parameters, `$json`, binary metadata, output headers, and error messages; redact all parsed secret values (plus `base64`, `encodeURIComponent`, and `user:pass` password suffix variants for length >= 4) before returning output or throwing errors.
- Keep `options.includeErrorBodyOnError` disabled by default; when enabled, redact all secrets from error response bodies and truncate long tails before surfacing in errors.
- Never attach nested `options.*` (`collection`) dependencies to top-level parameter `displayOptions`, because `n8n-workflow`'s `NodeHelpers.getNodeParameters` `onlySimpleTypes` pass drops dependent top-level fields.
- Strip `Authorization`, `Proxy-Authorization`, and `Cookie` headers when following HTTP redirects to a different origin (`protocol + host + port`).
- Repository-specific exception to `github-core` §5.3: `deps` validates dependency updates with `npm run typecheck` and `npm test` without publishing `X.Y.Z` prereleases to npm, avoiding noisy devDependency releases on npmjs.com.
- Repository-specific exception to `github-core` §5.1 / §6.2: `dev` push builds produce and attach the self-contained `n8n-nodes-http-plus.tar.gz` bundle (plus `.sha256`) to the tagless `dev` draft release instead of desktop AppImage/Flatpak artifacts.

## External Compatibility Constraints

- Target `n8n-workflow` `>= 1.0.0` on Node.js `>= 22`, using Node built-in `node:http` / `node:https` with zero runtime npm dependencies.
- Keep `httpPlusSecrets.secrets` as `type: 'json'` with `typeOptions: { redactJsonLeaves: true }` and store strictly a flat JSON object (`{"alias":"token"}`), rejecting empty aliases/tokens, nested objects, and unresolved `***` / `CREDENTIAL_BLANKING_VALUE` sentinels before any HTTP request is made.
- Keep `httpPlusSecrets` credential using `displayOptions.hide: { secretMode: ['none'] }` (simple top-level property) so `NodeHelpers.getNodeParameters` and `getActiveCredentialTypes` behave consistently in the n8n UI.
- npm Trusted Publishing (OIDC) in GitHub Actions requires `npm >= 11.5.1`, `id-token: write`, no `NODE_AUTH_TOKEN`/`NPM_TOKEN`, and matching `package.json` `repository.url`.
