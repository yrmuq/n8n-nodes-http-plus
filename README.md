# @yrmuq/n8n-nodes-http-plus

An **n8n** community package providing the **HTTP+** (`httpPlus`) node and **HTTP+ Secrets** (`httpPlusSecrets`) credential type.

Designed for workflows where multiple upstream branches (for example, multiple `Set` nodes routing different bot/API aliases into a single HTTP request node) need different tokens **without** storing or exposing tokens in node parameters, `$json`, real-time UI execution previews, execution history, or error logs.

## Package Structure

- [credentials/HttpPlusSecrets.credentials.ts](./credentials/HttpPlusSecrets.credentials.ts) — **HTTP+ Secrets** (`httpPlusSecrets`) credential storing a JSON object (`{"alias": "token"}`) with n8n's `redactJsonLeaves: true` leaf masking.
- [nodes/HttpPlus/HttpPlus.node.ts](./nodes/HttpPlus/HttpPlus.node.ts) — **HTTP+** (`httpPlus`) node implementation.
- [nodes/HttpPlus/httpPlusHelpers.ts](./nodes/HttpPlus/httpPlusHelpers.ts) — strict JSON secret map parser, unresolved-mask guard, placeholder substitution, recursive redaction (`[REDACTED]`), URL/timeout validation, and native Node HTTP/HTTPS runner.

## How It Works

1. Create one **HTTP+ Secrets** credential and enter a JSON object mapping each alias to its token:
   ```json
   {
     "alerts": "token-1",
     "films": "token-2",
     "backups": "token-3"
   }
   ```
   When you reopen the credential in n8n, alias keys remain visible while saved token values are masked as `***`, allowing you to rotate a single token by alias without re-entering the other tokens. *(Note: values starting with `={{` are treated by n8n as expressions rather than masked leaves.)*
2. In your upstream `Set` nodes, pass only the plain alias (e.g. `bot_alias: "films"`), never the token itself.
3. In **HTTP+**, choose **Secret Mode** (`Bearer Token`, `Custom Header`, `Query Parameter`, `Basic Auth`, `Placeholder Only`, or `None`) and set **Secret Key** to an expression such as `={{ $json.bot_alias }}`.
4. At runtime inside `execute()`, **HTTP+** reads the decrypted JSON map, rejects any unresolved `***` mask before sending a request, injects the resolved token in memory, and scrubs all stored secret values (including `base64`, `encodeURIComponent`, and `user:pass` password suffixes) from response bodies, response headers, and error messages.

## Features

- **Methods**: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`
- **Secret Injection Modes**:
  - `None` (no credential required)
  - `Bearer Token` (`Authorization: Bearer <secret>`)
  - `Custom Header` (custom header name)
  - `Query Parameter` (custom query param name)
  - `Basic Auth` (optional username or `user:pass` secret)
  - `Placeholder Only` (`{{secret}}` and `{{secret:key}}` across URL, Query Params, Headers, and Body)
- **Payloads**: Query Parameters, Custom Headers, JSON (fields or raw JSON), Form Urlencoded, Raw text/body, and Binary Data upload
- **Options**: `Timeout (Seconds)`, `Ignore SSL Issues` (scoped per-request), `Follow Redirects` (strips `Authorization`/`Cookie` on cross-origin redirects), `Max Redirects`, `Response Format` (`Auto`, `JSON`, `Text`, `Binary File`), `Put Output File in Field`, `Include Response Headers & Status`, `Include Error Body on Error` (disabled by default; redacted when enabled), `Ignore Response Code`

## Installation in n8n

### Option 1: Install via n8n UI (Recommended)

1. Open **Settings → Community Nodes → Install** in n8n.
2. Enter:
   ```text
   @yrmuq/n8n-nodes-http-plus
   ```
3. Acknowledge the notice and click **Install**.

### Option 2: Self-Contained Bundle

Download `n8n-nodes-http-plus.tar.gz` from [GitHub Releases](https://github.com/yrmuq/n8n-nodes-http-plus/releases) and extract it into your mounted `nodes/node_modules` directory, then restart n8n.

## Running Tests

```bash
npm test
```
