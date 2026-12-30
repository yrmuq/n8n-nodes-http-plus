import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as http from 'node:http';
import { Readable } from 'node:stream';
import { CREDENTIAL_BLANKING_VALUE } from 'n8n-workflow';
import {
	buildHttpStatusErrorMessage,
	executeHttpRequest,
	expandSecretsForRedaction,
	parseOptionalTimeoutSeconds,
	parseSecretsMap,
	redactJsonValue,
	redactSecrets,
	resolveSecretValue,
	sanitizeErrorMessage,
	substituteSecretPlaceholders,
	validateHttpUrl,
} from '../nodes/HttpPlus/httpPlusHelpers';

describe('parseSecretsMap and resolveSecretValue', () => {
	it('parses JSON secret strings and pre-parsed objects and resolves keys safely', () => {
		const mapFromString = parseSecretsMap('{"alerts":"Token#One","films":"Token#Two","backups":"Token#Three"}');
		assert.deepEqual(mapFromString, {
			alerts: 'Token#One',
			films: 'Token#Two',
			backups: 'Token#Three',
		});
		assert.equal(resolveSecretValue(mapFromString, 'alerts'), 'Token#One');
		assert.equal(resolveSecretValue(mapFromString, ' films '), 'Token#Two');

		const mapFromObject = parseSecretsMap({ alerts: 'Token#One', films: 'Token#Two' });
		assert.deepEqual(mapFromObject, { alerts: 'Token#One', films: 'Token#Two' });
	});

	it('rejects exact and escaped duplicate aliases before JSON parsing loses them', () => {
		for (const source of ['{"a":"one","a":"two"}', '{"a":"one","\\u0061":"two"}']) {
			assert.throws(() => parseSecretsMap(source), { code: 'HTTP-007' });
		}
		const values = { 'a"b': 'c":d', b: '\\' };
		assert.deepEqual(parseSecretsMap(JSON.stringify(values)), values);
	});

	it('rejects non-JSON, empty, nested, masked (*** / blank sentinel), duplicate, or missing keys without leaking values', () => {
		for (const bad of [
			'',
			'   ',
			'{}',
			'[]',
			'"just-a-string"',
			'alerts=Token#One',
			'{"a":""}',
			'{"a":"   "}',
			'{"a":123}',
			'{"nested":{"inner":"Token#One"}}',
			'{"arr":["Token#One"]}',
			'{"__proto__":"leak"}',
			'{" a":"x","a ":"y"}',
			'{"alerts":"Token#One","films":"***"}',
			JSON.stringify({ alerts: 'Token#One', films: CREDENTIAL_BLANKING_VALUE }),
		]) {
			assert.throws(
				() => parseSecretsMap(bad),
				(err: unknown) => {
					assert.ok(err instanceof Error);
					assert.ok(!err.message.includes('Token#One'));
					return true;
				},
			);
		}

		const map = parseSecretsMap('{"alerts":"SuperSecretValue!"}');
		assert.throws(
			() => resolveSecretValue(map, 'missing'),
			(err: unknown) => {
				assert.ok(err instanceof Error);
				assert.match(err.message, /not found/i);
				assert.ok(!err.message.includes('SuperSecretValue!'));
				return true;
			},
		);
		assert.throws(() => resolveSecretValue(map, '__proto__'));
		assert.throws(() => resolveSecretValue(map, 'constructor'));
		assert.throws(() => resolveSecretValue({ masked: '***' }, 'masked'), /unresolved mask/i);
		assert.throws(
			() => resolveSecretValue({ masked: CREDENTIAL_BLANKING_VALUE }, 'masked'),
			/unresolved mask/i,
		);
	});
});

describe('substituteSecretPlaceholders', () => {
	it('replaces {{secret}} and {{secret:key}} cleanly', () => {
		const map = parseSecretsMap('{"alerts":"TokA","backups":"TokB"}');
		assert.equal(
			substituteSecretPlaceholders('https://host/hook?t={{secret}}&b={{secret:backups}}', map, 'TokA'),
			'https://host/hook?t=TokA&b=TokB',
		);
		const slashMap = parseSecretsMap('{"team/alerts":"TokSlash","ops@prod":"TokAt"}');
		assert.equal(
			substituteSecretPlaceholders('https://host/hook?a={{secret:team/alerts}}&b={{secret:ops@prod}}', slashMap),
			'https://host/hook?a=TokSlash&b=TokAt',
		);
		assert.throws(() => substituteSecretPlaceholders('Bearer {{secret}}', map));
		assert.throws(() => substituteSecretPlaceholders('Bearer {{secret:unknown}}', map));
	});
});

describe('redaction, error formatting, URL, and timeout helpers', () => {
	it('redacts raw, base64, URL-encoded, and user:pass secrets across strings and JSON', () => {
		const map = parseSecretsMap('{"dav":"admin:Secret#99","bot":"BotToken#2026"}');
		const secrets = expandSecretsForRedaction(map);
		const b64 = Buffer.from('admin:Secret#99', 'utf8').toString('base64');
		const encoded = encodeURIComponent('BotToken#2026');

		const rawText = `auth=Basic ${b64} q=${encoded} bot=BotToken#2026 pw=Secret#99`;
		assert.equal(
			redactSecrets(rawText, secrets),
			'auth=Basic [REDACTED] q=[REDACTED] bot=[REDACTED] pw=[REDACTED]',
		);

		const redactedObj = redactJsonValue(
			{
				nested: [{ token: 'BotToken#2026', safe: 'ok' }],
				'Secret#99': 'value',
			},
			secrets,
		);
		assert.deepEqual(redactedObj, {
			nested: [{ token: '[REDACTED]', safe: 'ok' }],
			'[REDACTED]': 'value',
		});

		const protoInput = JSON.parse('{"__proto__":{"polluted":"BotToken#2026"},"ok":"ok"}') as unknown;
		const protoRedacted = redactJsonValue(protoInput, secrets) as Record<string, unknown>;
		assert.equal(({} as Record<string, unknown>).polluted, undefined);
		assert.equal(Object.getPrototypeOf(protoRedacted), Object.prototype);
		assert.deepEqual(Object.getOwnPropertyDescriptor(protoRedacted, '__proto__')?.value, {
			polluted: '[REDACTED]',
		});

		const formMap = parseSecretsMap('{"form":"a b!*(c)\'"}');
		const formSecrets = expandSecretsForRedaction(formMap);
		const formEncoded = new URLSearchParams({ token: 'a b!*(c)\'' }).toString();
		assert.equal(redactSecrets(formEncoded, formSecrets), 'token=[REDACTED]');
	});

	it('masks standalone short codes and preserves every colliding JSON field', () => {
		assert.equal(redactSecrets('pin=12 on 2012, id=1+2', ['12', '1+2']), 'pin=[REDACTED] on 2012, id=[REDACTED]');
		assert.deepEqual(redactJsonValue({ alpha: 1, beta: 2, '[REDACTED]': 3 }, ['alpha', 'beta']),
			{ '[REDACTED] (2)': 1, '[REDACTED] (3)': 2, '[REDACTED]': 3 });
	});

	it('closes the final stream when the redirect limit is exceeded', { timeout: 5000 }, async () => {
		const server = http.createServer((req, res) => {
			res.writeHead(302, { Location: '/again' });
			if (req.url === '/once') res.end();
			else res.flushHeaders();
		});
		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
		try {
			const root = 'http://127.0.0.1:' + (server.address() as { port: number }).port;
			for (const maxRedirects of [0, 1]) {
				const closed = new Promise<void>((resolve) => {
					server.once('connection', socket => socket.once('close', () => resolve()));
				});
				await assert.rejects(executeHttpRequest({
					url: root + (maxRedirects ? '/once' : '/again'), method: 'GET', headers: {},
					ignoreSslIssues: false, followRedirects: true, maxRedirects, streamResponse: true,
				}), { code: 'HTTP-019' });
				await closed;
			}
		} finally {
			server.closeAllConnections();
			server.close();
		}
	});

	it('accepts a literal IPv6 address', async (t) => {
		const server = http.createServer((_, res) => res.end('ok'));
		try {
			await new Promise<void>((resolve, reject) => {
				server.once('error', reject);
				server.listen(0, '::1', resolve);
			});
		} catch (error) {
			if (['EAFNOSUPPORT', 'EADDRNOTAVAIL'].includes((error as NodeJS.ErrnoException).code ?? '')) {
				return t.skip('IPv6 loopback unavailable');
			}
			throw error;
		}
		try {
			const response = await executeHttpRequest({
				url: 'http://[::1]:' + (server.address() as { port: number }).port, method: 'GET',
				headers: {}, ignoreSslIssues: false, followRedirects: false, maxRedirects: 0,
			});
			assert.equal(response.body.toString(), 'ok');
		} finally {
			server.closeAllConnections();
			server.close();
		}
	});

	it('sanitizes errors and includes error body only when opted in', () => {
		const secrets = expandSecretsForRedaction({ alerts: 'BotSecret#77' });
		assert.equal(
			buildHttpStatusErrorMessage(401, 'Unauthorized', 'bad token BotSecret#77', false, secrets),
			'HTTP request failed with status 401 Unauthorized.',
		);
		assert.equal(
			buildHttpStatusErrorMessage(401, 'Unauthorized', 'bad token BotSecret#77', true, secrets),
			'HTTP request failed with status 401 Unauthorized.\nbody:\nbad token [REDACTED]',
		);
		assert.equal(
			sanitizeErrorMessage(new Error('Request with BotSecret#77 failed'), secrets),
			'Request with [REDACTED] failed',
		);
	});

	it('validates HTTP/HTTPS URLs and timeout seconds', () => {
		assert.equal(validateHttpUrl(' https://example.com/path ').toString(), 'https://example.com/path');
		assert.throws(() => validateHttpUrl('ftp://example.com/file'));
		assert.throws(() => validateHttpUrl('not-a-url'));
		assert.equal(parseOptionalTimeoutSeconds(0, 'Timeout'), undefined);
		assert.equal(parseOptionalTimeoutSeconds(5, 'Timeout'), 5000);
		assert.throws(() => parseOptionalTimeoutSeconds(-2, 'Timeout'));
	});

	it('preserves HEAD on 303 redirect, supports streamed I/O, and caps buffered responses', async () => {
		const methodsSeen: string[] = [];
		const server = http.createServer((req, res) => {
			methodsSeen.push(req.method ?? 'UNKNOWN');
			if (req.url === '/redirect-303') {
				res.writeHead(303, { Location: '/target' });
				res.end();
				return;
			}
			if (req.url === '/target') {
				res.writeHead(200, { 'Content-Type': 'text/plain', 'X-Target': 'ok' });
				res.end(req.method === 'HEAD' ? undefined : 'head-target');
				return;
			}
			if (req.url === '/stream-echo') {
				res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
				req.pipe(res);
				return;
			}
			if (req.url === '/truncated') {
				res.writeHead(200, { 'Content-Length': '20', Connection: 'close' });
				res.end('short');
				return;
			}
			if (req.url === '/redirect-307') {
				res.writeHead(307, { Location: '/target' });
				res.end();
				return;
			}
			if (req.url === '/huge') {
				res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
				const chunk = Buffer.alloc(1024 * 1024, 0x61);
				let sent = 0;
				let closed = false;
				res.on('close', () => {
					closed = true;
				});
				const pushNext = (): void => {
					while (sent < 65 && !closed) {
						sent++;
						if (!res.write(chunk)) {
							res.once('drain', pushNext);
							return;
						}
					}
					if (!closed) {
						res.end();
					}
				};
				pushNext();
				return;
			}
			res.writeHead(404);
			res.end();
		});

		await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
		const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

		try {
			const headRes = await executeHttpRequest({
				method: 'HEAD',
				url: `${baseUrl}/redirect-303`,
				headers: {},
				followRedirects: true,
				maxRedirects: 5,
				ignoreSslIssues: false,
			});
			assert.equal(headRes.statusCode, 200);
			assert.deepEqual(methodsSeen, ['HEAD', 'HEAD']);

			const streamRes = await executeHttpRequest({
				method: 'POST',
				url: `${baseUrl}/stream-echo`,
				headers: { 'Content-Type': 'application/octet-stream' },
				body: Readable.from([Buffer.from('hello '), Buffer.from('stream')]),
				followRedirects: true,
				maxRedirects: 5,
				ignoreSslIssues: false,
				streamResponse: true,
			});
			assert.ok(streamRes.stream);
			const chunks: Buffer[] = [];
			for await (const chunk of streamRes.stream) {
				chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
			}
			assert.equal(Buffer.concat(chunks).toString('utf8'), 'hello stream');

			await assert.rejects(
				() =>
					executeHttpRequest({
						method: 'GET',
						url: `${baseUrl}/huge`,
						headers: {},
						followRedirects: false,
						maxRedirects: 0,
						ignoreSslIssues: false,
					}),
				{ code: 'HTTP-033', message: /maximum buffered size/i },
			);
			const options = { method: 'GET', headers: {}, followRedirects: true, maxRedirects: 2, ignoreSslIssues: false };
			const url = `${baseUrl}/truncated`;
			await assert.rejects(executeHttpRequest({ ...options, url }), { code: 'HTTP-032' });
			const file = await executeHttpRequest({ ...options, url, streamResponse: true });
			await assert.rejects(async () => {
				for await (const chunk of file.stream!) assert.ok(chunk);
			});
			assert.equal(file.streamFailure?.()?.code, 'HTTP-032');
			await assert.rejects(
				executeHttpRequest({
					...options, url: `${baseUrl}/redirect-307`, method: 'POST', body: Readable.from(['body']),
				}),
				{ code: 'HTTP-034' },
			);
		} finally {
			server.closeAllConnections?.();
			await new Promise<void>((r) => server.close(() => r()));
		}
	});
});
