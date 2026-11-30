import * as http from 'node:http';
import * as https from 'node:https';
import { URL } from 'node:url';

const MAX_TIMEOUT_MS = 2 ** 31 - 1;
const DEFAULT_ERROR_BODY_MAX_CHARS = 4000;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const PLACEHOLDER_RE = /\{\{secret(?::([A-Za-z0-9._:-]+))?\}\}/g;
const ENV_KEY_RE = /^[A-Za-z0-9._:-]+$/;
const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

export type SecretDeliveryMode =
	| 'none'
	| 'bearer'
	| 'header'
	| 'query'
	| 'basic'
	| 'placeholder';

export interface HttpRequestInput {
	method: string;
	url: string;
	headers: Record<string, string>;
	body?: Buffer;
	timeoutMs?: number;
	ignoreSslIssues: boolean;
	followRedirects: boolean;
	maxRedirects: number;
}

export interface HttpResponseResult {
	statusCode: number;
	statusMessage: string;
	headers: Record<string, string | string[]>;
	body: Buffer;
	finalUrl: string;
}

function unwrapMatchingQuotes(value: string): string {
	if (
		value.length >= 2 &&
		((value.startsWith('"') && value.endsWith('"')) ||
			(value.startsWith("'") && value.endsWith("'")))
	) {
		return value.slice(1, -1);
	}
	return value;
}

function assertValidSecretKey(key: string): string {
	const trimmed = key.trim();
	if (!trimmed) {
		throw new Error('Secret key name must not be empty.');
	}
	if (FORBIDDEN_KEYS.has(trimmed)) {
		throw new Error(`Secret key name "${trimmed}" is reserved and cannot be used.`);
	}
	return trimmed;
}

/**
 * Parses a masked credential string containing either a JSON object (`{"key":"value"}`)
 * or `KEY=VALUE` entries separated by newlines or `;` into a safe key-value map.
 * Never includes secret values in thrown error messages.
 */
export function parseSecretsMap(rawValue: unknown): Record<string, string> {
	if (typeof rawValue !== 'string' || rawValue.trim().length === 0) {
		throw new Error('HTTP+ Secrets "Secrets" must not be empty.');
	}

	const trimmed = rawValue.trim();
	const result: Record<string, string> = {};

	if (trimmed.startsWith('{')) {
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			throw new Error('HTTP+ Secrets JSON is invalid. Expected {"key":"value"} object.');
		}
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
			throw new Error('HTTP+ Secrets JSON must be a plain {"key":"value"} object.');
		}
		const entries = Object.entries(parsed as Record<string, unknown>);
		if (entries.length === 0) {
			throw new Error('HTTP+ Secrets JSON object must contain at least one secret.');
		}
		for (const [rawKey, rawVal] of entries) {
			const key = assertValidSecretKey(rawKey);
			if (typeof rawVal !== 'string' || rawVal.length === 0) {
				throw new Error(`Secret value for key "${key}" must be a non-empty string.`);
			}
			result[key] = rawVal;
		}
		return result;
	}

	const lines = rawValue.split(/\r?\n/);
	const tokens =
		lines.length === 1 && lines[0].includes(';') ? lines[0].split(';') : lines;

	for (const rawEntry of tokens) {
		const entry = rawEntry.trim();
		if (!entry || entry.startsWith('#')) {
			continue;
		}
		const eqIdx = entry.indexOf('=');
		if (eqIdx <= 0) {
			throw new Error(
				'HTTP+ Secrets entries must use JSON ({"key":"value"}) or KEY=VALUE format.',
			);
		}
		const key = assertValidSecretKey(entry.slice(0, eqIdx));
		if (!ENV_KEY_RE.test(key)) {
			throw new Error(`Invalid secret key "${key}". Use letters, numbers, ".", "_", ":", or "-".`);
		}
		const value = unwrapMatchingQuotes(entry.slice(eqIdx + 1).trim());
		if (value.length === 0) {
			throw new Error(`Secret value for key "${key}" must not be empty.`);
		}
		result[key] = value;
	}

	if (Object.keys(result).length === 0) {
		throw new Error('HTTP+ Secrets must contain at least one key=value secret entry.');
	}

	return result;
}

/**
 * Resolves a secret value by key name without risking prototype lookup or exposing secrets.
 */
export function resolveSecretValue(
	secretsMap: Record<string, string>,
	rawKey: unknown,
): string {
	if (typeof rawKey !== 'string' || rawKey.trim().length === 0) {
		throw new Error('Secret Key must not be empty.');
	}
	const key = rawKey.trim();
	if (FORBIDDEN_KEYS.has(key) || !Object.hasOwn(secretsMap, key)) {
		throw new Error(`Secret key "${key}" was not found in HTTP+ Secrets.`);
	}
	return secretsMap[key];
}

/**
 * Replaces `{{secret}}` (bound to `selectedSecret`) and `{{secret:key}}`
 * placeholders in a string without expanding non-secret expressions.
 */
export function substituteSecretPlaceholders(
	text: string,
	secretsMap: Record<string, string>,
	selectedSecret?: string,
): string {
	if (!text.includes('{{secret')) {
		return text;
	}
	return text.replace(PLACEHOLDER_RE, (_full, namedKey: string | undefined) => {
		if (namedKey) {
			return resolveSecretValue(secretsMap, namedKey);
		}
		if (selectedSecret === undefined) {
			throw new Error('Placeholder "{{secret}}" requires a valid Secret Key.');
		}
		return selectedSecret;
	});
}

/**
 * Collects unique non-empty secret strings and encodings (raw, base64, URL-encoded,
 * and `user:pass` password suffix) sorted longest-first for safe redaction.
 */
export function expandSecretsForRedaction(
	secretsMap: Record<string, string>,
	extraSecrets: readonly unknown[] = [],
): string[] {
	const expanded = new Set<string>();
	const candidates = [...Object.values(secretsMap), ...extraSecrets];

	for (const candidate of candidates) {
		if (typeof candidate !== 'string' || candidate.length === 0) {
			continue;
		}
		expanded.add(candidate);
		if (candidate.length >= 4) {
			expanded.add(Buffer.from(candidate, 'utf8').toString('base64'));
			expanded.add(encodeURIComponent(candidate));
			const colonIdx = candidate.indexOf(':');
			if (colonIdx !== -1) {
				const suffix = candidate.slice(colonIdx + 1);
				if (suffix.length >= 4) {
					expanded.add(suffix);
					expanded.add(encodeURIComponent(suffix));
				}
			}
		}
	}

	return Array.from(expanded).sort((a, b) => b.length - a.length);
}

/**
 * Replaces secret occurrences in arbitrary text with `[REDACTED]`.
 */
export function redactSecrets(text: string, secrets: readonly string[]): string {
	let result = text;
	const ordered = [...secrets].sort((a, b) => b.length - a.length);

	for (const secret of ordered) {
		if (!secret) continue;
		if (secret.length >= 4) {
			result = result.split(secret).join('[REDACTED]');
		} else if (result.trim() === secret) {
			result = '[REDACTED]';
		}
	}

	return result;
}

/**
 * Recursively redacts secret strings inside parsed JSON objects, arrays, and headers.
 */
export function redactJsonValue(value: unknown, secrets: readonly string[]): unknown {
	if (typeof value === 'string') {
		return redactSecrets(value, secrets);
	}
	if (Array.isArray(value)) {
		return value.map((item) => redactJsonValue(item, secrets));
	}
	if (value && typeof value === 'object') {
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			out[redactSecrets(k, secrets)] = redactJsonValue(v, secrets);
		}
		return out;
	}
	return value;
}

/**
 * Sanitizes arbitrary error messages before returning or throwing to n8n.
 */
export function sanitizeErrorMessage(error: unknown, secrets: readonly string[]): string {
	const raw = error instanceof Error ? error.message : String(error ?? '');
	const redacted = redactSecrets(raw, secrets).replace(/\r\n?/g, '\n').trim();
	return redacted || 'HTTP request failed.';
}

/**
 * Parses an optional timeout in seconds (`0` or blank disables timeout).
 */
export function parseOptionalTimeoutSeconds(rawValue: unknown, fieldLabel: string): number | undefined {
	if (rawValue === undefined || rawValue === null || rawValue === '') {
		return undefined;
	}
	const seconds = typeof rawValue === 'number' ? rawValue : Number(rawValue);
	if (!Number.isFinite(seconds) || seconds < 0) {
		throw new Error(`${fieldLabel} must be a non-negative number of seconds.`);
	}
	if (seconds === 0) {
		return undefined;
	}
	const ms = Math.round(seconds * 1000);
	if (ms < 1) {
		return 1;
	}
	if (ms > MAX_TIMEOUT_MS) {
		throw new Error(`${fieldLabel} exceeds maximum supported timeout.`);
	}
	return ms;
}

/**
 * Validates that a URL is a well-formed `http:` or `https:` URL.
 */
export function validateHttpUrl(rawUrl: unknown): URL {
	if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
		throw new Error('URL must not be empty.');
	}
	let parsed: URL;
	try {
		parsed = new URL(rawUrl.trim());
	} catch {
		throw new Error('URL is not a valid HTTP/HTTPS URL.');
	}
	if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
		throw new Error(`Unsupported URL protocol "${parsed.protocol}". Only http: and https: are allowed.`);
	}
	return parsed;
}

function truncateOutput(text: string, maxChars = DEFAULT_ERROR_BODY_MAX_CHARS): string {
	if (text.length <= maxChars) {
		return text;
	}
	return `...[truncated ${text.length - maxChars} chars]...\n${text.slice(-maxChars)}`;
}

/**
 * Builds a sanitized error message for non-2xx HTTP responses, optionally
 * appending a redacted response body preview.
 */
export function buildHttpStatusErrorMessage(
	statusCode: number,
	statusMessage: string,
	responseBodyText: string,
	includeErrorBody: boolean,
	secrets: readonly string[],
): string {
	const suffix = statusMessage ? ` ${statusMessage}` : '';
	const base = `HTTP request failed with status ${statusCode}${suffix}.`;
	if (!includeErrorBody || !responseBodyText.trim()) {
		return base;
	}
	const safeBody = truncateOutput(redactSecrets(responseBodyText, secrets).trim());
	return safeBody ? `${base}\nbody:\n${safeBody}` : base;
}

function normalizeHeaders(headers: Record<string, string>): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(headers)) {
		const cleanKey = k.trim();
		if (cleanKey) {
			out[cleanKey] = v;
		}
	}
	return out;
}

function hasHeaderCaseInsensitive(headers: Record<string, string>, name: string): boolean {
	const lower = name.toLowerCase();
	return Object.keys(headers).some((k) => k.toLowerCase() === lower);
}

function stripCrossOriginSensitiveHeaders(headers: Record<string, string>): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(headers)) {
		const lower = k.toLowerCase();
		if (lower === 'authorization' || lower === 'proxy-authorization' || lower === 'cookie') {
			continue;
		}
		out[k] = v;
	}
	return out;
}

function stripBodyHeaders(headers: Record<string, string>): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(headers)) {
		const lower = k.toLowerCase();
		if (lower === 'content-length' || lower === 'content-type') {
			continue;
		}
		out[k] = v;
	}
	return out;
}

function performSingleRequest(
	method: string,
	targetUrl: URL,
	headers: Record<string, string>,
	body: Buffer | undefined,
	timeoutMs: number | undefined,
	ignoreSslIssues: boolean,
): Promise<HttpResponseResult> {
	return new Promise<HttpResponseResult>((resolve, reject) => {
		const isHttps = targetUrl.protocol === 'https:';
		const reqHeaders = { ...headers };
		if (body !== undefined && !hasHeaderCaseInsensitive(reqHeaders, 'content-length')) {
			reqHeaders['Content-Length'] = String(body.length);
		}

		const requestOptions: https.RequestOptions = {
			method,
			hostname: targetUrl.hostname,
			port: targetUrl.port || (isHttps ? 443 : 80),
			path: `${targetUrl.pathname}${targetUrl.search}`,
			headers: reqHeaders,
			...(isHttps ? { rejectUnauthorized: !ignoreSslIssues } : {}),
		};

		let settled = false;
		const finishError = (err: unknown) => {
			if (settled) return;
			settled = true;
			if (timer !== undefined) clearTimeout(timer);
			reject(err instanceof Error ? err : new Error(String(err)));
		};

		const req = isHttps
			? https.request(requestOptions)
			: http.request(requestOptions);

		let timer: ReturnType<typeof setTimeout> | undefined;
		if (timeoutMs !== undefined) {
			timer = setTimeout(() => {
				req.destroy(new Error(`HTTP request timed out after ${timeoutMs}ms.`));
			}, timeoutMs);
		}

		req.on('error', finishError);

		req.on('response', (res) => {
			const chunks: Buffer[] = [];
			res.on('data', (chunk: Buffer | string) => {
				chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
			});
			res.on('error', finishError);
			res.on('end', () => {
				if (settled) return;
				settled = true;
				if (timer !== undefined) clearTimeout(timer);
				resolve({
					statusCode: res.statusCode ?? 0,
					statusMessage: res.statusMessage ?? '',
					headers: res.headers as Record<string, string | string[]>,
					body: Buffer.concat(chunks),
					finalUrl: targetUrl.toString(),
				});
			});
		});

		if (body !== undefined && body.length > 0) {
			req.write(body);
		}
		req.end();
	});
}

/**
 * Executes an HTTP/HTTPS request with scoped TLS control, timeouts, and
 * redirect handling that strips auth/cookie headers on cross-origin hops.
 */
export async function executeHttpRequest(input: HttpRequestInput): Promise<HttpResponseResult> {
	let currentUrl = validateHttpUrl(input.url);
	let currentMethod = input.method.toUpperCase();
	let currentHeaders = normalizeHeaders(input.headers);
	let currentBody = input.body;

	const deadline = input.timeoutMs !== undefined ? Date.now() + input.timeoutMs : undefined;
	const maxHops = input.followRedirects ? Math.max(0, input.maxRedirects) : 0;

	for (let hop = 0; hop <= maxHops; hop++) {
		const remainingMs =
			deadline !== undefined ? Math.max(1, deadline - Date.now()) : undefined;
		if (deadline !== undefined && Date.now() >= deadline) {
			throw new Error(`HTTP request timed out after ${input.timeoutMs}ms.`);
		}

		const response = await performSingleRequest(
			currentMethod,
			currentUrl,
			currentHeaders,
			currentBody,
			remainingMs,
			input.ignoreSslIssues,
		);

		const locationHeader = response.headers.location;
		const rawLocation = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
		if (
			!input.followRedirects ||
			!REDIRECT_STATUS_CODES.has(response.statusCode) ||
			!rawLocation
		) {
			return response;
		}

		if (hop === maxHops) {
			throw new Error(`Exceeded maximum redirects (${maxHops}).`);
		}

		const nextUrl = validateHttpUrl(new URL(rawLocation, currentUrl).toString());
		if (nextUrl.origin !== currentUrl.origin) {
			currentHeaders = stripCrossOriginSensitiveHeaders(currentHeaders);
		}

		if (
			response.statusCode === 303 ||
			((response.statusCode === 301 || response.statusCode === 302) &&
				currentMethod === 'POST')
		) {
			currentMethod = 'GET';
			currentBody = undefined;
			currentHeaders = stripBodyHeaders(currentHeaders);
		}

		currentUrl = nextUrl;
	}

	throw new Error('HTTP redirect loop terminated unexpectedly.');
}
