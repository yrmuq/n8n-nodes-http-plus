# Error codes

| Code | Meaning / Cause |
| --- | --- |
| `HTTP-001` | Secret alias is empty. |
| `HTTP-002` | Secret alias is reserved. |
| `HTTP-003` | The HTTP+ Secrets value is empty. |
| `HTTP-004` | The HTTP+ Secrets value contains invalid JSON. |
| `HTTP-005` | The secrets dictionary is not a JSON object. |
| `HTTP-006` | The secrets dictionary has no entries. |
| `HTTP-007` | Two entries use the same normalized alias. |
| `HTTP-008` | A secret value is empty or is not a string. |
| `HTTP-009` | The stored secret still contains an unresolved mask. |
| `HTTP-010` | The selected secret key is empty. |
| `HTTP-011` | The selected key is absent from the secrets dictionary. |
| `HTTP-012` | The default placeholder has no selected secret. |
| `HTTP-013` | The configured timeout is negative or invalid. |
| `HTTP-014` | The configured timeout exceeds the supported range. |
| `HTTP-015` | The request URL is empty. |
| `HTTP-016` | The request URL cannot be parsed. |
| `HTTP-017` | The request URL uses an unsupported protocol. |
| `HTTP-018` | The HTTP request exceeded its timeout. |
| `HTTP-019` | The response exceeded the configured redirect limit. |
| `HTTP-020` | The HTTP redirect loop ended prematurely. |
| `HTTP-021` | The custom secret header name is empty. |
| `HTTP-022` | The custom secret query parameter name is empty. |
| `HTTP-023` | The request body contains invalid JSON. |
| `HTTP-024` | The input binary field name is empty. |
| `HTTP-025` | The remote server returned an HTTP client error. |
| `HTTP-026` | The remote server returned an HTTP server error. |
| `HTTP-027` | A response configured as JSON cannot be parsed. |
| `HTTP-028` | The configured secret mode is unsupported. |
| `HTTP-029` | n8n could not retrieve the HTTP+ Secrets credential. |
| `HTTP-030` | An HTTP request or response stream failed. |
| `HTTP-031` | An n8n input, expression, or output operation failed. |
| `HTTP-032` | The HTTP response ended before all expected data arrived. |
| `HTTP-033` | The buffered HTTP response exceeded the 64 MiB limit. |
| `HTTP-034` | A redirect requires resending a streamed request body that cannot be replayed. |
| `HTTP-035` | n8n cancelled the execution. |
| `HTTP-036` | A redirect to a different origin would resend a body containing a secret. |
| `HTTP-037` | Two request body fields resolve to the same JSON key. |
