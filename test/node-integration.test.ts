import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { Readable } from 'node:stream';
import type { IBinaryData, IExecuteFunctions, INode, INodeExecutionData, INodeParameters } from 'n8n-workflow';
import { CREDENTIAL_BLANKING_VALUE, NodeHelpers, NodeOperationError } from 'n8n-workflow';
import { HttpPlusSecrets } from '../credentials/HttpPlusSecrets.credentials';
import { HttpPlus } from '../nodes/HttpPlus/HttpPlus.node';

interface CapturedRequest {
	method: string;
	url: string;
	headers: http.IncomingHttpHeaders;
	body: string;
}

function createMockExecuteContext(opts: {
	parameters: INodeParameters;
	credentials: Record<string, Record<string, unknown>>;
	continueOnFail?: boolean;
	signal?: AbortSignal;
	credentialForItem?: (itemIndex: number) => Record<string, unknown>;
	inputItems?: INodeExecutionData[];
}): IExecuteFunctions {
	const fakeNode: INode = {
		id: 'http-plus-node-1',
		name: 'HTTP+',
		type: '@yrmuq/n8n-nodes-http-plus.httpPlus',
		typeVersion: 1,
		position: [0, 0],
		parameters: opts.parameters,
	};
	const items: INodeExecutionData[] = opts.inputItems ?? [{ json: {} }];

	const resolveExpr = (val: unknown, itemIndex: number): unknown => {
		if (typeof val === 'string' && val.startsWith('={{') && val.endsWith('}}')) {
			const expr = val.slice(3, -2).trim();
			const fn = new Function('$json', `return (${expr});`);
			return fn(items[itemIndex]?.json ?? {});
		}
		return val;
	};

	return {
		getInputData: () => items,
		getNodeParameter: (name: string, itemIndex: number, fallback?: unknown) => {
			let raw: unknown;
			if (name in opts.parameters) {
				raw = opts.parameters[name];
			} else if (name.includes('.')) {
				const parts = name.split('.');
				let cur: unknown = opts.parameters;
				for (const part of parts) {
					if (cur && typeof cur === 'object' && part in (cur as Record<string, unknown>)) {
						cur = (cur as Record<string, unknown>)[part];
					} else {
						cur = undefined;
						break;
					}
				}
				raw = cur;
			}
			if (raw === undefined) {
				return fallback;
			}
			return resolveExpr(raw, itemIndex);
		},
		getExecutionCancelSignal: () => opts.signal,
		getCredentials: async (type: string, index = 0) => {
			if (opts.credentialForItem) return opts.credentialForItem(index);
			const cred = opts.credentials[type];
			if (!cred) {
				throw new Error(`Missing test credential: ${type}`);
			}
			return cred;
		},
		getNode: () => fakeNode,
		continueOnFail: () => opts.continueOnFail ?? false,
		helpers: {
			assertBinaryData: (itemIndex: number, propertyName: string): IBinaryData => {
				const bin = items[itemIndex]?.binary?.[propertyName];
				if (!bin) {
					throw new Error(`Missing binary property "${propertyName}"`);
				}
				return bin;
			},
			getBinaryDataBuffer: async (itemIndex: number, propertyName: string): Promise<Buffer> => {
				const bin = items[itemIndex]?.binary?.[propertyName];
				if (!bin) {
					throw new Error(`Missing binary property "${propertyName}"`);
				}
				return Buffer.from(bin.data, 'base64');
			},
			getBinaryStream: async (id: string): Promise<Readable> => {
				for (const item of items) {
					for (const bin of Object.values(item.binary ?? {})) {
						if (bin.id === id) {
							return Readable.from([Buffer.from(bin.data, 'base64')]);
						}
					}
				}
				throw new Error(`Missing binary stream "${id}"`);
			},
			prepareBinaryData: async (
				data: Buffer | Readable,
				filePath?: string,
				mimeType?: string,
			): Promise<IBinaryData> => {
				let buffer: Buffer;
				if (Buffer.isBuffer(data)) {
					buffer = data;
				} else {
					const chunks: Buffer[] = [];
					for await (const chunk of data) {
						chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
					}
					buffer = Buffer.concat(chunks);
				}
				return {
					data: buffer.toString('base64'),
					fileName: filePath,
					mimeType: mimeType ?? 'application/octet-stream',
				};
			},
		},
	} as unknown as IExecuteFunctions;
}

describe('HttpPlus node integration', () => {
	let tmpDir: string;
	let httpServer: http.Server;
	let httpServer2: http.Server;
	let httpsServer: https.Server;
	let httpUrl: string;
	let http2Url: string;
	let httpsUrl: string;
	const captured: CapturedRequest[] = [];
	const captured2: CapturedRequest[] = [];

	before(async () => {
		tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'n8n-http-plus-test-'));
		const keyPath = path.join(tmpDir, 'key.pem');
		const certPath = path.join(tmpDir, 'cert.pem');
		execFileSync('openssl', [
			'req',
			'-x509',
			'-newkey',
			'rsa:2048',
			'-keyout',
			keyPath,
			'-out',
			certPath,
			'-days',
			'1',
			'-nodes',
			'-subj',
			'/CN=127.0.0.1',
		]);

		const handleRequest =
			(log: CapturedRequest[]) => (req: http.IncomingMessage, res: http.ServerResponse) => {
				const chunks: Buffer[] = [];
				req.on('data', (c: Buffer) => chunks.push(c));
				req.on('end', () => {
					const body = Buffer.concat(chunks).toString('utf8');
					log.push({
						method: req.method ?? 'GET',
						url: req.url ?? '/',
						headers: req.headers,
						body,
					});

					if (req.url?.startsWith('/echo')) {
						res.writeHead(200, {
							'Content-Type': 'application/json',
							'X-Echo-Auth': String(req.headers.authorization ?? ''),
						});
						res.end(
							JSON.stringify({
								ok: true,
								url: req.url,
								echoAuth: req.headers.authorization ?? null,
								echoHeader: req.headers['x-api-key'] ?? null,
								echoCustom: req.headers['x-secret-header'] ?? null,
								body,
							}),
						);
						return;
					}

					if (req.url === '/metadata') {
						res.writeHead(200, 'Info FakeValue', { 'Content-Type': 'application/FakeValue' });
						res.end('ok');
						return;
					}

					if (req.url === '/replay' || req.url === '/replay-local') {
						res.writeHead(307, { Location: (req.url === '/replay' ? http2Url : httpUrl) + '/echo' });
						res.end();
						return;
					}

					if (req.url === '/redirect-cross-origin') {
						res.writeHead(302, { Location: `${http2Url}/echo` });
						res.end();
						return;
					}

					if (req.url === '/error-leak') {
						res.writeHead(401, { 'Content-Type': 'application/json' });
						res.end(
							JSON.stringify({
								error: `Invalid auth ${req.headers.authorization ?? ''}`,
							}),
						);
						return;
					}

					if (req.url === '/slow') {
						setTimeout(() => {
							if (!res.writableEnded) {
								res.writeHead(200, { 'Content-Type': 'text/plain' });
								res.end('late');
							}
						}, 400);
						return;
					}

					if (req.url === '/binary') {
						res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
						res.end(Buffer.from([0x01, 0x02, 0x03, 0x04]));
						return;
					}

					res.writeHead(200, { 'Content-Type': 'text/plain' });
					res.end('plain-ok');
				});
			};

		httpServer = http.createServer(handleRequest(captured));
		httpServer2 = http.createServer(handleRequest(captured2));
		httpsServer = https.createServer(
			{
				key: fs.readFileSync(keyPath),
				cert: fs.readFileSync(certPath),
			},
			handleRequest(captured),
		);

		await Promise.all([
			new Promise<void>((r) => httpServer.listen(0, '127.0.0.1', () => r())),
			new Promise<void>((r) => httpServer2.listen(0, '127.0.0.1', () => r())),
			new Promise<void>((r) => httpsServer.listen(0, '127.0.0.1', () => r())),
		]);

		httpUrl = `http://127.0.0.1:${(httpServer.address() as { port: number }).port}`;
		http2Url = `http://127.0.0.1:${(httpServer2.address() as { port: number }).port}`;
		httpsUrl = `https://127.0.0.1:${(httpsServer.address() as { port: number }).port}`;
	});

	after(async () => {
		await Promise.all([
			new Promise<void>((r) => httpServer.close(() => r())),
			new Promise<void>((r) => httpServer2.close(() => r())),
			new Promise<void>((r) => httpsServer.close(() => r())),
		]);
		fs.rmSync(tmpDir, { recursive: true, force: true });
	});

	it('exposes expected HTTP+ node and HTTP+ Secrets metadata and preserves parameters in NodeHelpers', () => {
		const node = new HttpPlus();
		const cred = new HttpPlusSecrets();

		assert.equal(node.description.displayName, 'HTTP+');
		assert.equal(node.description.name, 'httpPlus');
		assert.equal(cred.displayName, 'HTTP+ Secrets');
		assert.equal(cred.name, 'httpPlusSecrets');
		assert.equal(cred.properties[0]?.name, 'secrets');
		assert.equal(cred.properties[0]?.type, 'json');
		assert.deepEqual(cred.properties[0]?.typeOptions, { redactJsonLeaves: true });

		const creds = node.description.credentials ?? [];
		assert.equal(creds.length, 1);
		assert.equal(creds[0].name, 'httpPlusSecrets');

		assert.deepEqual(
			creds
				.filter((c) => NodeHelpers.displayParameter({ secretMode: 'none' }, c, null, node.description))
				.map((c) => c.name),
			[],
		);
		assert.deepEqual(
			creds
				.filter((c) => NodeHelpers.displayParameter({ secretMode: 'bearer' }, c, null, node.description))
				.map((c) => c.name),
			['httpPlusSecrets'],
		);

		for (const mode of ['none', 'bearer', 'header', 'query', 'basic', 'placeholder'] as const) {
			const fakeNode = {
				typeVersion: 1,
				parameters: {
					method: 'POST',
					url: 'https://example.com',
					secretMode: mode,
					secretKey: 'alerts',
				},
			};
			const resolved = NodeHelpers.getNodeParameters(
				node.description.properties,
				fakeNode.parameters,
				true,
				false,
				fakeNode,
				node.description,
			);
			assert.equal(resolved?.secretMode, mode);
		}
	});

	it('routes multiple items with different dynamic bot tokens through one HTTP+ node and redacts all secrets', async () => {
		const node = new HttpPlus();
		const secretsMap = {
			alerts: 'MattermostAlertsToken#111',
			backups: 'MattermostBackupToken#222',
		};

		const ctx = createMockExecuteContext({
			parameters: {
				method: 'POST',
				url: `${httpUrl}/echo`,
				secretMode: 'bearer',
				secretKey: '={{$json.bot}}',
				sendBody: true,
				contentType: 'json',
				specifyBody: 'json',
				jsonBody: '={{ {"message": $json.msg} }}',
				options: { fullResponse: true },
			},
			credentials: {
				httpPlusSecrets: {
					secrets: JSON.stringify(secretsMap),
				},
			},
			inputItems: [
				{ json: { bot: 'alerts', msg: 'Disk ok' } },
				{ json: { bot: 'backups', msg: 'Backup ok' } },
			],
		});

		const output = await node.execute.call(ctx);
		assert.equal(output[0].length, 2);

		const req1 = captured.at(-2)!;
		const req2 = captured.at(-1)!;
		assert.equal(req1.headers.authorization, `Bearer ${secretsMap.alerts}`);
		assert.equal(req2.headers.authorization, `Bearer ${secretsMap.backups}`);

		const serialized = JSON.stringify(output);
		assert.ok(!serialized.includes(secretsMap.alerts));
		assert.ok(!serialized.includes(secretsMap.backups));
		assert.equal((output[0][0].json.data as { echoAuth: string }).echoAuth, 'Bearer [REDACTED]');
		assert.equal(
			(output[0][1].json.headers as { 'x-echo-auth': string })['x-echo-auth'],
			'Bearer [REDACTED]',
		);
	});

	it('keeps Basic Auth item-local across a batch and handles credential errors per item', async () => {
		const node = new HttpPlus();
		const before = captured.length;
		const [outputs] = await node.execute.call(createMockExecuteContext({
			parameters: { url: httpUrl + '/echo', secretMode: 'basic', secretKey: 'key', secretBasicUsername: 'tester' },
			credentials: {}, inputItems: Array.from({ length: 100 }, () => ({ json: {} })),
			continueOnFail: true,
			credentialForItem(index) {
				if (index === 5) throw Error('private credential error');
				return { secrets: { key: index === 1 ? 'OtherValue' : 'DummyValue' } };
			},
		}));
		assert.equal(outputs.length, 100);
		assert.equal(captured.length, before + 99);
		assert.equal(captured[before + 1].headers.authorization, 'Basic ' + Buffer.from('tester:OtherValue').toString('base64'));
		assert.match(String(outputs[5].json.error), /HTTP-029/);
		assert.doesNotMatch(JSON.stringify(outputs), /private credential error/);
		assert.deepEqual(outputs[5].pairedItem, { item: 5 });
		for (const [index, item] of outputs.entries()) {
			if (index !== 5) assert.equal(item.json.echoAuth, 'Basic [REDACTED]');
		}
	});

	it('cancels the outstanding request and never starts the next item even with continue on fail', async () => {
		const controller = new AbortController();
		const before = captured.length;
		httpServer.once('request', () => controller.abort());
		await assert.rejects(new HttpPlus().execute.call(createMockExecuteContext({
			parameters: { url: httpUrl + '/slow', secretMode: 'none' },
			credentials: {}, inputItems: [{ json: {} }, { json: {} }], continueOnFail: true, signal: controller.signal,
		})), /HTTP-035/);
		assert.equal(captured.length, before + 1);
	});

	it('redacts metadata in normal and binary responses', async () => {
		for (const responseFormat of ['text', 'file']) {
			const [[item]] = await new HttpPlus().execute.call(createMockExecuteContext({
				parameters: { url: httpUrl + '/metadata', secretMode: 'placeholder', options: { fullResponse: true, responseFormat } },
				credentials: { httpPlusSecrets: { secrets: { key: 'FakeValue' } } },
			}));
			assert.equal(item.json.statusMessage, 'Info [REDACTED]');
			assert.doesNotMatch(JSON.stringify(item), /FakeValue/);
			if (responseFormat === 'file') assert.equal(item.binary?.data.mimeType, 'application/octet-stream');
		}
	});

	it('transfers buffered and streamed binary payloads with and without a known length', async () => {
		for (const method of ['GET', 'DELETE', 'HEAD', 'OPTIONS', 'POST', 'PATCH', 'PUT']) {
			for (const extra of [{}, { id: 'stream' }, { id: 'stream', bytes: 4 }]) {
				const data = { data: Buffer.from('abcd').toString('base64'), mimeType: 'text/plain', ...extra };
				await new HttpPlus().execute.call(createMockExecuteContext({
					parameters: { method, url: httpUrl + '/echo', secretMode: 'none', sendBody: true, contentType: 'binaryData' },
					credentials: {}, inputItems: [{ json: {}, binary: { data } }],
				}));
				assert.equal(captured.at(-1)?.body, 'abcd', method);
				if (extra.bytes) assert.equal(captured.at(-1)?.headers['content-length'], '4');
			}
		}
	});

	it('encodes URL substitutions and permits explicitly formatted paths', async () => {
		const key = 'a b#c&d/e';
		const credentials = { httpPlusSecrets: { secrets: { key, path: 'a/b' } } };
		await new HttpPlus().execute.call(createMockExecuteContext({
			parameters: { url: httpUrl + '/echo/{{secret:key}}?item={{secret:key}}&end=yes', secretMode: 'placeholder' },
			credentials,
		}));
		const encoded = encodeURIComponent(key);
		assert.equal(captured.at(-1)?.url, '/echo/' + encoded + '?item=' + encoded + '&end=yes');
		await new HttpPlus().execute.call(createMockExecuteContext({
			parameters: { url: httpUrl + '/echo/{{secret:path}}', secretMode: 'placeholder', options: { encodeUrlPlaceholders: false } },
			credentials,
		}));
		assert.equal(captured.at(-1)?.url, '/echo/a/b');
	});

	it('refuses cross-origin secret body replays and conflicting JSON keys', async () => {
		const credentials = { httpPlusSecrets: { secrets: { key: 'FakeValue', other: 'FakeValue' } } };
		const send = (params: INodeParameters) => new HttpPlus().execute.call(createMockExecuteContext({
			parameters: { method: 'POST', url: httpUrl + '/replay', secretMode: 'placeholder', sendBody: true, ...params },
			credentials,
		}));
		const before = captured2.length;
		for (const params of [
			{ contentType: 'raw', body: 'hello {{secret:key}}' },
			{ contentType: 'json', jsonBody: '{"nested":["{{secret:key}}"]}' },
			{ contentType: 'form-urlencoded', formParameters: { parameter: [{ name: 'a', value: '{{secret:key}}' }] } },
		]) {
			await assert.rejects(send(params), /HTTP-036/);
		}
		await assert.rejects(send({ jsonBody: '{"{{secret:key}}":1,"{{secret:other}}":2}' }), /HTTP-037/);
		assert.equal(captured2.length, before);
		await send({ url: httpUrl + '/replay-local', contentType: 'raw', body: '{{secret:key}}' });
		assert.equal(captured.at(-1)?.body, 'FakeValue');
		await send({ contentType: 'raw', body: 'plain' });
		assert.equal(captured2.at(-1)?.body, 'plain');
		const [[item]] = await send({ url: httpUrl + '/redirect-cross-origin', options: { followRedirects: false, fullResponse: true } });
		assert.equal(item.json.statusCode, 302);
	});

	it('supports header, query, basic, placeholder, and none secret modes cleanly with JSON secrets', async () => {
		const node = new HttpPlus();
		const creds = {
			httpPlusSecrets: {
				secrets: JSON.stringify({
					api: 'HeaderSecret#9',
					q: 'QuerySecret#9',
					dav: 'admin:DavPass#9',
					inline: 'InlineSecret#9',
				}),
			},
		};

		// Custom header
		await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'GET',
					url: `${httpUrl}/echo`,
					secretMode: 'header',
					secretKey: 'api',
					secretHeaderName: 'X-API-Key',
					options: {},
				},
				credentials: creds,
			}),
		);
		assert.equal(captured.at(-1)!.headers['x-api-key'], 'HeaderSecret#9');

		// Query parameter (and verifies URL-encoded redaction)
		const queryOut = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'GET',
					url: `${httpUrl}/echo`,
					secretMode: 'query',
					secretKey: 'q',
					secretQueryName: 'token',
					options: {},
				},
				credentials: creds,
			}),
		);
		assert.ok(captured.at(-1)!.url.includes('token=QuerySecret%239'));
		assert.ok(!JSON.stringify(queryOut).includes('QuerySecret'));

		// Basic auth
		await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'GET',
					url: `${httpUrl}/echo`,
					secretMode: 'basic',
					secretKey: 'dav',
					options: {},
				},
				credentials: creds,
			}),
		);
		assert.equal(
			captured.at(-1)!.headers.authorization,
			`Basic ${Buffer.from('admin:DavPass#9', 'utf8').toString('base64')}`,
		);

		// Placeholder only in raw body + headers
		await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'POST',
					url: `${httpUrl}/echo`,
					secretMode: 'placeholder',
					sendHeaders: true,
					headerParameters: { parameter: [{ name: 'X-Custom', value: 'v-{{secret:inline}}' }] },
					sendBody: true,
					contentType: 'raw',
					rawContentType: 'text/plain',
					body: 'payload={{secret:inline}}',
					options: {},
				},
				credentials: creds,
			}),
		);
		assert.equal(captured.at(-1)!.headers['x-custom'], 'v-InlineSecret#9');
		assert.equal(captured.at(-1)!.body, 'payload=InlineSecret#9');

		// None mode (no credential required)
		const noneOut = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'GET',
					url: `${httpUrl}/plain`,
					secretMode: 'none',
					options: {},
				},
				credentials: {},
			}),
		);
		assert.deepEqual(noneOut[0][0].json, { data: 'plain-ok' });
	});

	it('strips Authorization on cross-origin redirect and supports Ignore SSL Issues, Timeout, and Binary download', async () => {
		const node = new HttpPlus();
		const secret = 'RedirectSecret#44';
		const creds = { httpPlusSecrets: { secrets: JSON.stringify({ bot: secret }) } };

		// 1. Cross-origin redirect strips Authorization header
		await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'GET',
					url: `${httpUrl}/redirect-cross-origin`,
					secretMode: 'bearer',
					secretKey: 'bot',
					options: { followRedirects: true },
				},
				credentials: creds,
			}),
		);
		assert.equal(captured2.at(-1)!.headers.authorization, undefined);

		// 2. Self-signed HTTPS fails by default, succeeds with allowUnauthorizedCerts: true
		await assert.rejects(() =>
			node.execute.call(
				createMockExecuteContext({
					parameters: {
						method: 'GET',
						url: `${httpsUrl}/echo`,
						secretMode: 'none',
						options: {},
					},
					credentials: {},
				}),
			),
		);
		const tlsOk = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'GET',
					url: `${httpsUrl}/echo`,
					secretMode: 'bearer',
					secretKey: 'bot',
					options: { allowUnauthorizedCerts: true },
				},
				credentials: creds,
			}),
		);
		assert.equal(tlsOk[0][0].json.ok, true);

		// 3. Timeout
		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							method: 'GET',
							url: `${httpUrl}/slow`,
							secretMode: 'none',
							options: { timeout: 0.05 },
						},
						credentials: {},
					}),
				),
			/HTTP-018.*timed out/i,
		);

		// 4. Error body hidden by default, redacted when opted in
		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							method: 'GET',
							url: `${httpUrl}/error-leak`,
							secretMode: 'bearer',
							secretKey: 'bot',
							options: {},
						},
						credentials: creds,
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.equal(err.message, '[HTTP-025] HTTP request failed with status 401 Unauthorized.');
				return true;
			},
		);

		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							method: 'GET',
							url: `${httpUrl}/error-leak`,
							secretMode: 'bearer',
							secretKey: 'bot',
							options: { includeErrorBodyOnError: true },
						},
						credentials: creds,
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.match(err.message, /Bearer \[REDACTED\]/);
				assert.ok(!err.message.includes(secret));
				return true;
			},
		);

		// 5. Binary download
		const binOut = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'GET',
					url: `${httpUrl}/binary`,
					secretMode: 'none',
					options: { responseFormat: 'file', outputPropertyName: 'payload' },
				},
				credentials: {},
			}),
		);
		assert.deepEqual(
			Buffer.from(binOut[0][0].binary!.payload.data, 'base64'),
			Buffer.from([0x01, 0x02, 0x03, 0x04]),
		);
	});

	it('supports single-alias update, key reordering, add/remove alias, and stops unresolved *** masks before sending requests', async () => {
		const node = new HttpPlus();
		const capturedBeforeMask = captured.length;

		// 1. Unresolved '***' or CREDENTIAL_BLANKING_VALUE stops before any HTTP call
		for (const maskedSecrets of [
			JSON.stringify({ alerts: 'FakeTokAlerts1', films: '***', backups: 'FakeTokBackups1' }),
			JSON.stringify({ alerts: 'FakeTokAlerts1', films: CREDENTIAL_BLANKING_VALUE }),
		]) {
			await assert.rejects(
				() =>
					node.execute.call(
						createMockExecuteContext({
							parameters: {
								method: 'POST',
								url: `${httpUrl}/echo`,
								secretMode: 'bearer',
								secretKey: '={{$json.bot_alias}}',
								options: {},
							},
							credentials: {
								httpPlusSecrets: { secrets: maskedSecrets },
							},
							inputItems: [{ json: { bot_alias: 'alerts' } }],
						}),
					),
				(err: unknown) => {
					assert.ok(err instanceof NodeOperationError);
					assert.match(err.message, /unresolved mask/i);
					assert.ok(!err.message.includes('FakeTokAlerts1'));
					assert.ok(!err.message.includes('FakeTokBackups1'));
					return true;
				},
			);
		}
		assert.equal(captured.length, capturedBeforeMask, 'Must not send HTTP request when any leaf is masked');

		// 2. Replace films token + reorder keys -> films uses new token, others preserve original tokens
		const updatedCreds = {
			httpPlusSecrets: {
				secrets: {
					backups: 'FakeTokBackups1',
					films: 'FakeTokFilms2',
					alerts: 'FakeTokAlerts1',
				},
			},
		};
		const multiOut = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'POST',
					url: `${httpUrl}/echo`,
					secretMode: 'bearer',
					secretKey: '={{$json.bot_alias}}',
					options: {},
				},
				credentials: updatedCreds,
				inputItems: [
					{ json: { bot_alias: 'alerts' } },
					{ json: { bot_alias: 'films' } },
					{ json: { bot_alias: 'backups' } },
				],
			}),
		);
		assert.equal(multiOut[0].length, 3);
		assert.equal(captured.at(-3)!.headers.authorization, 'Bearer FakeTokAlerts1');
		assert.equal(captured.at(-2)!.headers.authorization, 'Bearer FakeTokFilms2');
		assert.equal(captured.at(-1)!.headers.authorization, 'Bearer FakeTokBackups1');

		// 3. Add alias 'ci' and remove 'backups' -> 'ci' succeeds, 'backups' fails without leaking secrets
		const editedCreds = {
			httpPlusSecrets: {
				secrets: JSON.stringify({
					films: 'FakeTokFilms2',
					alerts: 'FakeTokAlerts1',
					ci: 'FakeTokCi3',
				}),
			},
		};
		await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'POST',
					url: `${httpUrl}/echo`,
					secretMode: 'bearer',
					secretKey: '={{$json.bot_alias}}',
					options: {},
				},
				credentials: editedCreds,
				inputItems: [{ json: { bot_alias: 'ci' } }],
			}),
		);
		assert.equal(captured.at(-1)!.headers.authorization, 'Bearer FakeTokCi3');

		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							method: 'POST',
							url: `${httpUrl}/echo`,
							secretMode: 'bearer',
							secretKey: '={{$json.bot_alias}}',
							options: {},
						},
						credentials: editedCreds,
						inputItems: [{ json: { bot_alias: 'backups' } }],
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.match(err.message, /Secret key "backups" was not found/i);
				assert.ok(!err.message.includes('FakeTok'));
				return true;
			},
		);
	});

	it('strips custom secret headers on cross-origin redirect, streams binary payloads, handles missing credentials with HTTP-029, and avoids __proto__ pollution', async () => {
		const node = new HttpPlus();
		const creds = {
			httpPlusSecrets: {
				secrets: JSON.stringify({ alerts: 'HdrSecret#88', 'team/ops': 'SlashSecret#99' }),
			},
		};

		// Cross-origin redirect must strip secretMode=header AND headerParameters containing {{secret:...}}
		captured.length = 0;
		captured2.length = 0;
		const redirectOut = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'GET',
					url: `${httpUrl}/redirect-cross-origin`,
					secretMode: 'header',
					secretKey: 'alerts',
					secretHeaderName: 'X-API-Key',
					sendHeaders: true,
					headerParameters: {
						parameter: [{ name: 'X-Secret-Header', value: '{{secret:team/ops}}' }],
					},
					options: { followRedirects: true },
				},
				credentials: creds,
			}),
		);
		assert.equal(redirectOut[0][0].json.echoHeader, null);
		assert.equal(redirectOut[0][0].json.echoCustom, null);
		assert.equal(captured2.at(-1)!.headers['x-api-key'], undefined);
		assert.equal(captured2.at(-1)!.headers['x-secret-header'], undefined);

		// Missing credentials throws NodeOperationError with [HTTP-029]
		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							method: 'GET',
							url: `${httpUrl}/echo`,
							secretMode: 'bearer',
							secretKey: 'alerts',
							options: {},
						},
						credentials: {},
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.match(err.message, /\[HTTP-029\]/);
				return true;
			},
		);

		// Streamed binary upload (via metadata.id -> getBinaryStream) + streamed responseFormat='file'
		captured.length = 0;
		const streamOut = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'POST',
					url: `${httpUrl}/echo`,
					secretMode: 'none',
					sendBody: true,
					contentType: 'binaryData',
					inputDataFieldName: 'upload',
					options: { responseFormat: 'file', outputPropertyName: 'dl' },
				},
				credentials: creds,
				inputItems: [
					{
						json: {},
						binary: {
							upload: {
								id: 'stream-id-1',
								data: Buffer.from('streamed-upload-payload').toString('base64'),
								mimeType: 'application/octet-stream',
							},
						},
					},
				],
			}),
		);
		assert.equal(captured.at(-1)!.body, 'streamed-upload-payload');
		const downloadedJson = JSON.parse(
			Buffer.from(streamOut[0][0].binary!.dl.data, 'base64').toString('utf8'),
		) as Record<string, unknown>;
		assert.equal(downloadedJson.body, 'streamed-upload-payload');

		// __proto__ key in bodyParameters keypair must not pollute Object.prototype
		await node.execute.call(
			createMockExecuteContext({
				parameters: {
					method: 'POST',
					url: `${httpUrl}/echo`,
					secretMode: 'none',
					sendBody: true,
					contentType: 'json',
					specifyBody: 'keypair',
					bodyParameters: {
						parameter: [{ name: '__proto__', value: 'polluted-test' }],
					},
					options: {},
				},
				credentials: creds,
			}),
		);
		assert.equal(({} as Record<string, unknown>).polluted, undefined);
	});
});
