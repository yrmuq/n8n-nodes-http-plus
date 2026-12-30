import { NodeFailure } from './errors';
import * as http from 'node:http';
import * as https from 'node:https';
import type { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { URL } from 'node:url';
import { CREDENTIAL_BLANKING_VALUE } from 'n8n-workflow';

const MAX_TIMEOUT_MS = 2 ** 31 - 1;
const MAX_BUFFERED_RESPONSE_BYTES = 64 * 1024 * 1024;
const DEFAULT_ERROR_BODY_MAX_CHARS = 4000;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MASKED_LEAF_VALUE = '***';
const PLACEHOLDER_RE = /\{\{secret(?::([^}\r\n]+))?\}\}/g;
const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

export function setOwnProperty(target: Record<string, unknown>, key: string, value: unknown): void {
	Object.defineProperty(target, key, {
		value,
		enumerable: true,
		writable: true,
		configurable: true,
	});
}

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
	body?: Buffer | Readable;
	contentLength?: number;
	timeoutMs?: number;
	ignoreSslIssues: boolean;
	followRedirects: boolean;
	maxRedirects: number;
	sensitiveHeaders?: readonly string[];
	sensitiveBody?: boolean;
	signal?: AbortSignal;
	streamResponse?: boolean;
	ignoreResponseCode?: boolean;
}

export interface HttpResponseResult {
	statusCode: number;
	statusMessage: string;
	headers: Record<string, string | string[]>;
	body: Buffer;
	stream?: Readable;
	abortStream?: () => void;
	streamFailure?: () => NodeFailure | undefined;
	finalUrl: string;
}

function assertValidSecretKey(key: string): string {
	const trimmed = key.trim();
	if (!trimmed) {
		throw new NodeFailure('HTTP-001', 'Secret alias key must not be empty.');
	}
	if (FORBIDDEN_KEYS.has(trimmed)) {
		throw new NodeFailure('HTTP-002', `Secret alias key "${trimmed}" is reserved and cannot be used.`);
	}
	return trimmed;
}

function isMaskedSentinel(value: string): boolean {
	return value === MASKED_LEAF_VALUE || value === CREDENTIAL_BLANKING_VALUE;
}

/**
 * Parses a credential value containing a flat JSON object (`{"alias":"token"}`)
 * either as a JSON string or a pre-parsed plain object. Rejects empty aliases,
 * nested objects/arrays, empty values, and unresolved mask sentinels (`***`).
 * Never includes secret values in thrown error messages.
 */
export function parseSecretsMap(rawValue: unknown): Record<string, string> {
	let parsed: unknown;
	if (typeof rawValue === 'string') {
		const trimmed = rawValue.trim();
		if (trimmed.length === 0) {
			throw new NodeFailure('HTTP-003', 'HTTP+ Secrets "Secrets" must not be empty.');
		}
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			throw new NodeFailure('HTTP-004', 'HTTP+ Secrets must be a valid JSON object ({"alias": "token"}).');
		}
	} else {
		parsed = rawValue;
	}

	if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
		throw new NodeFailure('HTTP-005', 'HTTP+ Secrets must be a JSON object mapping aliases to tokens.');
	}

	const entries = Object.entries(parsed as Record<string, unknown>);
	if (entries.length === 0) {
		throw new NodeFailure('HTTP-006', 'HTTP+ Secrets JSON object must contain at least one alias.');
	}

	const result: Record<string, string> = {};
	for (const [rawKey, rawVal] of entries) {
		const key = assertValidSecretKey(rawKey);
		if (Object.hasOwn(result, key)) {
			throw new NodeFailure('HTTP-007', `Duplicate secret alias "${key}" in HTTP+ Secrets.`);
		}
		if (typeof rawVal !== 'string' || rawVal.trim().length === 0) {
			throw new NodeFailure('HTTP-008', `Secret value for alias "${key}" must be a non-empty string.`);
		}
		if (isMaskedSentinel(rawVal.trim())) {
			throw new NodeFailure(
				'HTTP-009',
				`Secret value for alias "${key}" is an unresolved mask ("***"). Re-save the token in HTTP+ Secrets.`,
			);
		}
		result[key] = rawVal;
	}

	// In valid flat JSON each key has a colon. JSON.parse silently drops earlier duplicates.
	if (typeof rawValue === 'string') {
		let keys = 0;
		for (const match of rawValue.matchAll(/"(?:\\.|[^"\\])*"(\s*:)?/g)) {
			if (match[1]) keys++;
		}
		if (keys !== entries.length) {
			throw new NodeFailure('HTTP-007', 'Duplicate secret alias in HTTP+ Secrets.');
		}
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
		throw new NodeFailure('HTTP-010', 'Secret Key must not be empty.');
	}
	const key = rawKey.trim();
	if (FORBIDDEN_KEYS.has(key) || !Object.hasOwn(secretsMap, key)) {
		throw new NodeFailure('HTTP-011', `Secret key "${key}" was not found in HTTP+ Secrets.`);
	}
	const val = secretsMap[key];
	if (isMaskedSentinel(val.trim())) {
		throw new NodeFailure(
			'HTTP-009',
			`Secret value for alias "${key}" is an unresolved mask ("***"). Re-save the token in HTTP+ Secrets.`,
		);
	}
	return val;
}

/**
 * Replaces `{{secret}}` (bound to `selectedSecret`) and `{{secret:key}}`
 * placeholders in a string without expanding non-secret expressions.
 */
export function substituteSecretPlaceholders(
	text: string,
	secretsMap: Record<string, string>,
	selectedSecret?: string,
	transform?: (secret: string) => string,
): string {
	if (!text.includes('{{secret')) {
		return text;
	}
	return text.replace(PLACEHOLDER_RE, (_full, namedKey: string | undefined) => {
		const value = namedKey ? resolveSecretValue(secretsMap, namedKey) : selectedSecret;
		if (value === undefined) {
			throw new NodeFailure('HTTP-012', 'Placeholder "{{secret}}" requires a valid Secret Key.');
		}
		return transform ? transform(value) : value;
	});
}

function addEncodedVariants(expanded: Set<string>, value: string): void {
	expanded.add(value);
	if (value.length >= 4) {
		expanded.add(encodeURIComponent(value));
		const formEncoded = new URLSearchParams({ v: value }).toString().slice(2);
		expanded.add(formEncoded);
	}
}

/**
 * Collects unique non-empty secret strings and encodings (raw, base64, URL-encoded,
 * form-urlencoded, and `user:pass` password suffix) sorted longest-first for safe redaction.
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
		addEncodedVariants(expanded, candidate);
		if (candidate.length >= 4) {
			expanded.add(Buffer.from(candidate, 'utf8').toString('base64'));
			const colonIdx = candidate.indexOf(':');
			if (colonIdx !== -1) {
				const suffix = candidate.slice(colonIdx + 1);
				if (suffix.length >= 4) {
					addEncodedVariants(expanded, suffix);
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
		} else if (result.includes(secret)) {
			// A short code can also be a digit in a date or a syllable inside a word.
			const escaped = secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
			result = result.replace(new RegExp('(?<![\\p{L}\\p{N}])' + escaped + '(?![\\p{L}\\p{N}])', 'gu'), '[REDACTED]');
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
		const nextIndex = new Map<string, number>();
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			const base = redactSecrets(k, secrets);
			let name = base;
			if (name !== k) {
				let index = nextIndex.get(base) ?? 2;
				while (Object.hasOwn(out, name) || Object.hasOwn(value, name)) {
					name = base + ' (' + index++ + ')';
				}
				nextIndex.set(base, index);
			}
			setOwnProperty(out, name, redactJsonValue(v, secrets));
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
		throw new NodeFailure('HTTP-013', `${fieldLabel} must be a non-negative number of seconds.`);
	}
	if (seconds === 0) {
		return undefined;
	}
	const ms = Math.round(seconds * 1000);
	if (ms < 1) {
		return 1;
	}
	if (ms > MAX_TIMEOUT_MS) {
		throw new NodeFailure('HTTP-014', `${fieldLabel} exceeds maximum supported timeout.`);
	}
	return ms;
}

/**
 * Validates that a URL is a well-formed `http:` or `https:` URL.
 */
export function validateHttpUrl(rawUrl: unknown): URL {
	if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
		throw new NodeFailure('HTTP-015', 'URL must not be empty.');
	}
	let parsed: URL;
	try {
		parsed = new URL(rawUrl.trim());
	} catch {
		throw new NodeFailure('HTTP-016', 'URL is not a valid HTTP/HTTPS URL.');
	}
	if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
		throw new NodeFailure('HTTP-017', `Unsupported URL protocol "${parsed.protocol}". Only http: and https: are allowed.`);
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
 * Builds a sanitized error message for HTTP errors, optionally
 * appending a redacted response body preview.
 */
export function buildHttpStatusErrorMessage(
	statusCode: number,
	statusMessage: string,
	responseBodyText: string,
	includeErrorBody: boolean,
	secrets: readonly string[],
): string {
	const suffix = statusMessage ? ' ' + redactSecrets(statusMessage, secrets) : '';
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

function stripCrossOriginSensitiveHeaders(
	headers: Record<string, string>,
	sensitiveHeaders: readonly string[] = [],
): Record<string, string> {
	const sensitive = new Set(sensitiveHeaders.map((h) => h.trim().toLowerCase()).filter(Boolean));
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(headers)) {
		const lower = k.toLowerCase();
		if (
			lower === 'authorization' ||
			lower === 'proxy-authorization' ||
			lower === 'cookie' ||
			sensitive.has(lower)
		) {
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
		if (lower === 'content-length' || lower === 'content-type' || lower === 'transfer-encoding') {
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
	body: Buffer | Readable | undefined,
	contentLength: number | undefined,
	timeoutMs: number | undefined,
	ignoreSslIssues: boolean,
	shouldStreamResponse: (statusCode: number, locationHeader: string | undefined) => boolean,
	signal?: AbortSignal,
): Promise<HttpResponseResult> {
	return new Promise<HttpResponseResult>((resolve, reject) => {
		const isHttps = targetUrl.protocol === 'https:';
		const reqHeaders = { ...headers };
		if (
			body &&
			!hasHeaderCaseInsensitive(reqHeaders, 'content-length') &&
			!hasHeaderCaseInsensitive(reqHeaders, 'transfer-encoding')
		) {
			const length = Buffer.isBuffer(body) ? body.length : contentLength;
			if (length !== undefined) {
				reqHeaders['Content-Length'] = String(length);
			} else {
				reqHeaders['Transfer-Encoding'] = 'chunked';
			}
		}

		const requestOptions: https.RequestOptions = {
			method,
			hostname: targetUrl.hostname.replace(/^\[|\]$/g, ''),
			signal,
			port: targetUrl.port || (isHttps ? 443 : 80),
			path: `${targetUrl.pathname}${targetUrl.search}`,
			headers: reqHeaders,
			...(isHttps ? { rejectUnauthorized: !ignoreSslIssues } : {}),
		};

		let settled = false;
		let timeoutError: NodeFailure | undefined;
		let timer: ReturnType<typeof setTimeout> | undefined;
		const clearTimer = () => {
			if (timer !== undefined) {
				clearTimeout(timer);
				timer = undefined;
			}
		};
		const finishError = (err: unknown) => {
			if (settled) return;
			settled = true;
			clearTimer();
			reject(err instanceof Error ? err : new Error(String(err)));
		};

		const req = isHttps
			? https.request(requestOptions)
			: http.request(requestOptions);

		if (timeoutMs !== undefined) {
			timer = setTimeout(() => {
				timeoutError = new NodeFailure('HTTP-018', `HTTP request timed out after ${timeoutMs}ms.`);
				finishError(timeoutError);
				req.destroy(timeoutError);
			}, timeoutMs);
		}

		req.on('error', finishError);

		req.on('response', (res) => {
			const statusCode = res.statusCode ?? 0;
			const locationHeader = res.headers.location;
			const rawLocation = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
			const interrupted = () =>
				timeoutError ?? new NodeFailure('HTTP-032', 'HTTP response stream closed unexpectedly.');
			if (shouldStreamResponse(statusCode, rawLocation)) {
				if (settled) return;
				settled = true;
				res.once('end', clearTimer);
				res.once('close', clearTimer);
				res.once('error', clearTimer);
				resolve({
					statusCode,
					statusMessage: res.statusMessage ?? '',
					headers: res.headers as Record<string, string | string[]>,
					body: Buffer.alloc(0),
					stream: res,
					streamFailure: () => (res.aborted ? interrupted() : undefined),
					abortStream: () => {
						clearTimer();
						req.destroy();
					},
					finalUrl: targetUrl.toString(),
				});
				return;
			}

			const chunks: Buffer[] = [];
			let totalBytes = 0;
			res.on('data', (chunk: Buffer | string) => {
				const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
				totalBytes += buf.length;
				if (totalBytes > MAX_BUFFERED_RESPONSE_BYTES) {
					const err = new NodeFailure(
						'HTTP-033',
						`HTTP response exceeded maximum buffered size (${MAX_BUFFERED_RESPONSE_BYTES} bytes).`,
					);
					finishError(err);
					res.destroy();
					req.destroy();
					return;
				}
				chunks.push(buf);
			});
			res.on('error', (err) => finishError(res.aborted ? interrupted() : err));
			res.on('close', () => {
				if (!settled && !res.readableEnded) {
					finishError(interrupted());
				}
			});
			res.on('end', () => {
				if (settled) return;
				settled = true;
				clearTimer();
				resolve({
					statusCode,
					statusMessage: res.statusMessage ?? '',
					headers: res.headers as Record<string, string | string[]>,
					body: Buffer.concat(chunks),
					finalUrl: targetUrl.toString(),
				});
			});
		});

		if (Buffer.isBuffer(body)) {
			if (body.length > 0) {
				req.write(body);
			}
			req.end();
		} else if (body) {
			void pipeline(body, req).catch((err) => {
				req.destroy(err instanceof Error ? err : new Error(String(err)));
				finishError(err);
			});
		} else {
			req.end();
		}
	});
}

/**
 * Executes an HTTP/HTTPS request with scoped TLS control, timeouts, and
 * redirect handling that strips auth/cookie and sensitive headers on cross-origin hops.
 */
export async function executeHttpRequest(input: HttpRequestInput): Promise<HttpResponseResult> {
	let currentUrl = validateHttpUrl(input.url);
	let currentMethod = input.method.toUpperCase();
	let currentHeaders = normalizeHeaders(input.headers);
	let currentBody = input.body;
	let currentContentLength = input.contentLength;

	const deadline = input.timeoutMs !== undefined ? Date.now() + input.timeoutMs : undefined;
	const maxHops = input.followRedirects ? Math.max(0, input.maxRedirects) : 0;

	for (let hop = 0; hop <= maxHops; hop++) {
		input.signal?.throwIfAborted();
		const remainingMs =
			deadline !== undefined ? Math.max(1, deadline - Date.now()) : undefined;
		if (deadline !== undefined && Date.now() >= deadline) {
			throw new NodeFailure('HTTP-018', `HTTP request timed out after ${input.timeoutMs}ms.`);
		}

		const isRedirectHop = (statusCode: number, rawLocation: string | undefined): boolean =>
			Boolean(
				input.followRedirects &&
					REDIRECT_STATUS_CODES.has(statusCode) &&
					rawLocation &&
					hop < maxHops,
			);

		const response = await performSingleRequest(
			currentMethod,
			currentUrl,
			currentHeaders,
			currentBody,
			currentContentLength,
			remainingMs,
			input.ignoreSslIssues,
			(statusCode, rawLocation) =>
				Boolean(
					input.streamResponse &&
						!isRedirectHop(statusCode, rawLocation) &&
						(statusCode < 400 || input.ignoreResponseCode),
				),
			input.signal,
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
			response.abortStream?.();
			throw new NodeFailure('HTTP-019', `Exceeded maximum redirects (${maxHops}).`);
		}

		const nextUrl = validateHttpUrl(new URL(rawLocation, currentUrl).toString());
		const crossOrigin = nextUrl.origin !== currentUrl.origin;
		if (crossOrigin) {
			currentHeaders = stripCrossOriginSensitiveHeaders(currentHeaders, input.sensitiveHeaders);
		}

		if (
			(response.statusCode === 303 && currentMethod !== 'HEAD') ||
			((response.statusCode === 301 || response.statusCode === 302) &&
				currentMethod === 'POST')
		) {
			currentMethod = 'GET';
			currentBody = undefined;
			currentContentLength = undefined;
			currentHeaders = stripBodyHeaders(currentHeaders);
		} else if (currentBody !== undefined && crossOrigin && input.sensitiveBody) {
			throw new NodeFailure('HTTP-036', 'Cannot send a request body containing secrets to another origin.');
		} else if (currentBody !== undefined && !Buffer.isBuffer(currentBody)) {
			throw new NodeFailure('HTTP-034', 'Cannot replay streamed binary body across HTTP redirect.');
		}

		currentUrl = nextUrl;
	}

	throw new NodeFailure('HTTP-020', 'HTTP redirect loop terminated unexpectedly.');
}
