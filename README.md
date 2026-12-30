<div align="center">
  <img src="assets/logo.webp" alt="HTTP+" width="96">

  <h1>HTTP+</h1>

  [![npm](https://img.shields.io/npm/v/@yrmuq/n8n-nodes-http-plus)](https://www.npmjs.com/package/@yrmuq/n8n-nodes-http-plus)
  [![CI](https://github.com/yrmuq/n8n-nodes-http-plus/actions/workflows/check.yml/badge.svg)](https://github.com/yrmuq/n8n-nodes-http-plus/actions/workflows/check.yml)
</div>

---

> [!NOTE]
> For existing workflows, check URL placeholders before updating. HTTP+ now encodes each value as one URL component. Turn off `Encode URL Placeholders` only for trusted, already formatted paths. A placeholder supplying the entire URL is unchanged.

---

HTTP+ is a community node for n8n. It sends HTTP and HTTPS requests using Node.js and selects a stored credential value by alias. Workflows can route requests between accounts without passing tokens through item data.

<p align="center">
  <img src="assets/screenshot.webp" alt="screenshot" width="59%">
</p>

---

## Features

- Select a credential per item and inject it as a bearer token, custom header, query parameter, basic authentication, or placeholder.
- Send JSON, forms, raw bodies, or binary data and return JSON, text, or binary responses.
- Redact configured secrets from responses and surfaced errors. Strip standard authentication headers when following redirects to another origin.

---

<details>
<summary><h2>Configuration</h2></summary>

| Input | Action |
| --- | --- |
| `HTTP+ Secrets` | Store a flat JSON object with unique names, such as `{"alerts":"token-1","backups":"token-2"}`. n8n masks saved values and lets you rotate individual aliases. |
| `Secret Mode` | Select `Bearer Token`, `Custom Header`, `Query Parameter`, `Basic Auth`, `Placeholder Only`, or `None`. |
| `Secret Key` | Supply an alias or an n8n expression such as `={{ $json.bot_alias }}`. |
| `{{secret}}` and `{{secret:key}}` | Insert a stored value into the URL, query, headers, or body. The short form uses the selected key. Use the named form in `Placeholder Only` mode. |
| `Options` | Configure timeouts, certificate validation, redirects, response format, headers, and error bodies. Error bodies are disabled by default and redacted when enabled. |

A redirect to another origin cannot replay a body containing a secret placeholder. Status codes below 400 are returned normally. The response buffer limit is 64 MiB. Binary downloads stream directly and their contents are unchanged. Only standalone short values (one to three characters) are masked inside text. Use long, distinct secrets.

n8n treats credential values beginning with `={{` as expressions. Re-save a value if it still contains an unresolved `***` mask.

</details>

---

## Installation & Usage

Use Node.js 22 or later with an n8n installation that provides `n8n-workflow` 2.50.16 or later. Test development archives in a separate n8n instance. Drafts install under `@yrmuq/n8n-nodes-http-plus-dev` and use separate `HTTP+ dev` and `HTTP+ Secrets dev` entries.

### Release Scheme

Manual releases use `major`, `minor`, or fixes-only `patch` bumps after security checks. Automated dependency and security patches run weekly when qualifying changes are available on `main`. See the [latest stable release](https://github.com/yrmuq/n8n-nodes-http-plus/releases/latest) or [release history](https://github.com/yrmuq/n8n-nodes-http-plus/releases).

### Install from npm

In n8n, open **Settings → Community Nodes → Install**, enter `@yrmuq/n8n-nodes-http-plus`, and select **Install**. Use **Community Nodes** to update an existing npm installation.

### Install the portable archive

Download `n8n-nodes-http-plus.tar.gz` from the [latest stable release](https://github.com/yrmuq/n8n-nodes-http-plus/releases/latest). Verify the archive against the checksums attached to the release, then extract it into your n8n `nodes/node_modules` directory and restart n8n. Repeat with the newer stable archive to update a manual installation.

---

## License & Attribution

This package is distributed under the [MIT License](LICENSE).
