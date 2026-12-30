import { credentialName, displayName, nodeName } from '../identity';
import { NodeFailure, formatFailure } from './errors';
import type { Readable } from 'node:stream';
import type {
	IDataObject,
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
} from 'n8n-workflow';
import { NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';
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
	setOwnProperty,
	substituteSecretPlaceholders,
	validateHttpUrl,
} from './httpPlusHelpers';
import type { SecretDeliveryMode } from './httpPlusHelpers';

interface NameValuePair {
	name?: string;
	value?: string;
}

const VALID_SECRET_MODES = new Set<SecretDeliveryMode>([
	'none',
	'bearer',
	'header',
	'query',
	'basic',
	'placeholder',
]);

function setHeaderCaseInsensitive(
	headers: Record<string, string>,
	name: string,
	value: string,
): void {
	const lower = name.toLowerCase();
	for (const existing of Object.keys(headers)) {
		if (existing.toLowerCase() === lower) {
			delete headers[existing];
		}
	}
	headers[name] = value;
}

function hasHeaderCaseInsensitive(headers: Record<string, string>, name: string): boolean {
	const lower = name.toLowerCase();
	return Object.keys(headers).some((k) => k.toLowerCase() === lower);
}

function getFixedCollectionPairs(
	ctx: IExecuteFunctions,
	paramName: string,
	itemIndex: number,
): NameValuePair[] {
	const raw = ctx.getNodeParameter(paramName, itemIndex, {}) as {
		parameter?: NameValuePair[];
	};
	return Array.isArray(raw?.parameter) ? raw.parameter : [];
}

function setBodyField(target: Record<string, unknown>, key: string, value: unknown): void {
	if (Object.hasOwn(target, key)) {
		throw new NodeFailure('HTTP-037', 'Multiple request fields resolve to the same JSON key.');
	}
	setOwnProperty(target, key, value);
}

function substituteJsonDeep(value: unknown, substitute: (text: string) => string): unknown {
	if (typeof value === 'string') return substitute(value);
	if (Array.isArray(value)) return value.map((item) => substituteJsonDeep(item, substitute));
	if (value && typeof value === 'object') {
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			setBodyField(out, substitute(k), substituteJsonDeep(v, substitute));
		}
		return out;
	}
	return value;
}

/**
 * n8n node "HTTP+" that executes HTTP/HTTPS requests using dynamic key-mapped
 * secrets from "HTTP+ Secrets" without exposing secret values in workflow items,
 * execution history, UI previews, or error logs.
 */
export class HttpPlus implements INodeType {
	description: INodeTypeDescription = {
		displayName,
		name: nodeName,
		icon: 'file:httpPlus.svg',
		group: ['output'],
		version: 1,
		subtitle: '={{$parameter["method"] + " " + $parameter["url"]}}',
		description:
			'Execute HTTP/HTTPS requests with dynamic key-mapped encrypted secrets and automatic secret redaction',
		defaults: {
			name: displayName,
		},
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		credentials: [
			{
				name: credentialName,
				required: true,
				displayName: 'Secrets',
				displayOptions: {
					hide: {
						secretMode: ['none'],
					},
				},
			},
		],
		properties: [
			{
				displayName: 'Method',
				name: 'method',
				type: 'options',
				options: [
					{ name: 'DELETE', value: 'DELETE' },
					{ name: 'GET', value: 'GET' },
					{ name: 'HEAD', value: 'HEAD' },
					{ name: 'OPTIONS', value: 'OPTIONS' },
					{ name: 'PATCH', value: 'PATCH' },
					{ name: 'POST', value: 'POST' },
					{ name: 'PUT', value: 'PUT' },
				],
				default: 'GET',
				description: 'The HTTP method to use for the request',
			},
			{
				displayName: 'URL',
				name: 'url',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'https://api.example.com/v1/resource',
				description:
					'Target HTTP/HTTPS URL. Supports n8n expressions and {{secret}} / {{secret:key}} placeholders.',
			},
			{
				displayName: 'Secret Mode',
				name: 'secretMode',
				type: 'options',
				noDataExpression: true,
				options: [
					{
						name: 'None',
						value: 'none',
						description: 'Do not attach HTTP+ Secrets credential',
					},
					{
						name: 'Bearer Token',
						value: 'bearer',
						description: 'Inject secret as Authorization: Bearer <secret>',
					},
					{
						name: 'Custom Header',
						value: 'header',
						description: 'Inject secret into a specified HTTP request header',
					},
					{
						name: 'Query Parameter',
						value: 'query',
						description: 'Append secret as a URL query parameter',
					},
					{
						name: 'Basic Auth',
						value: 'basic',
						description: 'Inject Authorization: Basic credentials from secret',
					},
					{
						name: 'Placeholder Only',
						value: 'placeholder',
						description: 'Replace {{secret:key}} placeholders in URL, Headers, Query, and Body',
					},
				],
				default: 'bearer',
			},
			{
				displayName: 'Secret Key',
				name: 'secretKey',
				type: 'string',
				displayOptions: {
					show: {
						secretMode: ['bearer', 'header', 'query', 'basic'],
					},
				},
				default: '',
				required: true,
				placeholder: 'alerts or {{ $json.bot }}',
				description:
					'Key name inside HTTP+ Secrets whose value should be injected (supports n8n expressions)',
			},
			{
				displayName: 'Header Name',
				name: 'secretHeaderName',
				type: 'string',
				displayOptions: {
					show: {
						secretMode: ['header'],
					},
				},
				default: 'X-API-Key',
				required: true,
				description: 'HTTP header name for the injected secret',
			},
			{
				displayName: 'Query Parameter Name',
				name: 'secretQueryName',
				type: 'string',
				displayOptions: {
					show: {
						secretMode: ['query'],
					},
				},
				default: 'api_key',
				required: true,
				description: 'URL query parameter name for the injected secret',
			},
			{
				displayName: 'Username',
				name: 'secretBasicUsername',
				type: 'string',
				displayOptions: {
					show: {
						secretMode: ['basic'],
					},
				},
				default: '',
				required: false,
				description:
					'Optional Basic auth username. Leave empty if the stored secret already uses "username:password" format.',
			},
			// ----- Query Parameters -----
			{
				displayName: 'Send Query Parameters',
				name: 'sendQuery',
				type: 'boolean',
				default: false,
				description: 'Whether to send query parameters with the request',
			},
			{
				displayName: 'Query Parameters',
				name: 'queryParameters',
				type: 'fixedCollection',
				displayOptions: {
					show: {
						sendQuery: [true],
					},
				},
				typeOptions: {
					multipleValues: true,
				},
				placeholder: 'Add Parameter',
				default: {},
				options: [
					{
						name: 'parameter',
						displayName: 'Parameter',
						values: [
							{
								displayName: 'Name',
								name: 'name',
								type: 'string',
								default: '',
							},
							{
								displayName: 'Value',
								name: 'value',
								type: 'string',
								default: '',
							},
						],
					},
				],
			},
			// ----- Headers -----
			{
				displayName: 'Send Headers',
				name: 'sendHeaders',
				type: 'boolean',
				default: false,
				description: 'Whether to send custom HTTP headers with the request',
			},
			{
				displayName: 'Headers',
				name: 'headerParameters',
				type: 'fixedCollection',
				displayOptions: {
					show: {
						sendHeaders: [true],
					},
				},
				typeOptions: {
					multipleValues: true,
				},
				placeholder: 'Add Header',
				default: {},
				options: [
					{
						name: 'parameter',
						displayName: 'Header',
						values: [
							{
								displayName: 'Name',
								name: 'name',
								type: 'string',
								default: '',
							},
							{
								displayName: 'Value',
								name: 'value',
								type: 'string',
								default: '',
							},
						],
					},
				],
			},
			// ----- Body -----
			{
				displayName: 'Send Body',
				name: 'sendBody',
				type: 'boolean',
				default: false,
				description: 'Whether to send a request body',
			},
			{
				displayName: 'Body Content Type',
				name: 'contentType',
				type: 'options',
				noDataExpression: true,
				displayOptions: {
					show: {
						sendBody: [true],
					},
				},
				options: [
					{ name: 'JSON', value: 'json' },
					{ name: 'Form Urlencoded', value: 'form-urlencoded' },
					{ name: 'Raw', value: 'raw' },
					{ name: 'Binary Data', value: 'binaryData' },
				],
				default: 'json',
			},
			{
				displayName: 'Specify Body',
				name: 'specifyBody',
				type: 'options',
				noDataExpression: true,
				displayOptions: {
					show: {
						sendBody: [true],
						contentType: ['json'],
					},
				},
				options: [
					{ name: 'Using Fields Below', value: 'keypair' },
					{ name: 'Using JSON', value: 'json' },
				],
				default: 'json',
			},
			{
				displayName: 'Body Parameters',
				name: 'bodyParameters',
				type: 'fixedCollection',
				displayOptions: {
					show: {
						sendBody: [true],
						contentType: ['json'],
						specifyBody: ['keypair'],
					},
				},
				typeOptions: {
					multipleValues: true,
				},
				placeholder: 'Add Parameter',
				default: {},
				options: [
					{
						name: 'parameter',
						displayName: 'Parameter',
						values: [
							{
								displayName: 'Name',
								name: 'name',
								type: 'string',
								default: '',
							},
							{
								displayName: 'Value',
								name: 'value',
								type: 'string',
								default: '',
							},
						],
					},
				],
			},
			{
				displayName: 'JSON',
				name: 'jsonBody',
				type: 'json',
				displayOptions: {
					show: {
						sendBody: [true],
						contentType: ['json'],
						specifyBody: ['json'],
					},
				},
				default: '{}',
				description: 'JSON payload to send (supports expressions and {{secret}} placeholders)',
			},
			{
				displayName: 'Form Parameters',
				name: 'formParameters',
				type: 'fixedCollection',
				displayOptions: {
					show: {
						sendBody: [true],
						contentType: ['form-urlencoded'],
					},
				},
				typeOptions: {
					multipleValues: true,
				},
				placeholder: 'Add Parameter',
				default: {},
				options: [
					{
						name: 'parameter',
						displayName: 'Parameter',
						values: [
							{
								displayName: 'Name',
								name: 'name',
								type: 'string',
								default: '',
							},
							{
								displayName: 'Value',
								name: 'value',
								type: 'string',
								default: '',
							},
						],
					},
				],
			},
			{
				displayName: 'Content Type',
				name: 'rawContentType',
				type: 'string',
				displayOptions: {
					show: {
						sendBody: [true],
						contentType: ['raw'],
					},
				},
				default: 'text/plain',
				description: 'Content-Type header for the raw request body',
			},
			{
				displayName: 'Body',
				name: 'body',
				type: 'string',
				typeOptions: {
					rows: 5,
				},
				displayOptions: {
					show: {
						sendBody: [true],
						contentType: ['raw'],
					},
				},
				default: '',
				description: 'Raw body text to send',
			},
			{
				displayName: 'Input Binary Field',
				name: 'inputDataFieldName',
				type: 'string',
				displayOptions: {
					show: {
						sendBody: [true],
						contentType: ['binaryData'],
					},
				},
				default: 'data',
				required: true,
				description: 'Name of the binary property containing the payload to upload',
			},
			// ----- Options -----
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add option',
				default: {},
				options: [
					{
						displayName: 'Encode URL Placeholders',
						name: 'encodeUrlPlaceholders',
						type: 'boolean',
						default: true,
						description: 'Whether to encode each inserted secret as one URL component. Disable only for trusted, already formatted paths.',
					},
					{
						displayName: 'Follow Redirects',
						name: 'followRedirects',
						type: 'boolean',
						default: true,
						description:
							'Whether to follow redirects. When the origin changes, sensitive headers are removed and bodies containing secret placeholders cannot be replayed.',
					},
					{
						displayName: 'Ignore Response Code',
						name: 'ignoreResponseCode',
						type: 'boolean',
						default: false,
						description: 'Whether to return responses with status 400 or higher instead of throwing an error',
					},
					{
						displayName: 'Ignore SSL Issues',
						name: 'allowUnauthorizedCerts',
						type: 'boolean',
						default: false,
						description:
							'Whether to allow self-signed or invalid TLS certificates for this request only',
					},
					{
						displayName: 'Include Error Body on Error',
						name: 'includeErrorBodyOnError',
						type: 'boolean',
						default: false,
						description:
							'Whether to append the redacted response body to error messages on responses with status 400 or higher',
					},
					{
						displayName: 'Include Response Headers & Status',
						name: 'fullResponse',
						type: 'boolean',
						default: false,
						description:
							'Whether to return { statusCode, statusMessage, headers, data } instead of only the response body',
					},
					{
						displayName: 'Max Redirects',
						name: 'maxRedirects',
						type: 'number',
						typeOptions: {
							minValue: 0,
						},
						default: 5,
						description: 'Maximum number of redirects to follow when Follow Redirects is enabled',
					},
					{
						displayName: 'Put Output File in Field',
						name: 'outputPropertyName',
						type: 'string',
						default: 'data',
						description:
							'Binary property name to store the downloaded response when Response Format is Binary File',
					},
					{
						displayName: 'Response Format',
						name: 'responseFormat',
						type: 'options',
						options: [
							{ name: 'Auto', value: 'autodetect' },
							{ name: 'JSON', value: 'json' },
							{ name: 'Text', value: 'text' },
							{ name: 'Binary File', value: 'file' },
						],
						default: 'autodetect',
						description: 'How to parse the HTTP response body',
					},
					{
						displayName: 'Timeout (Seconds)',
						name: 'timeout',
						type: 'number',
						typeOptions: {
							minValue: 0,
						},
						default: 30,
						description: 'Maximum time in seconds for the HTTP request (0 disables timeout)',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		if (items.length === 0) {
			return [[]];
		}

		const secretMode = this.getNodeParameter('secretMode', 0, 'bearer') as SecretDeliveryMode;
		if (!VALID_SECRET_MODES.has(secretMode)) {
			throw new NodeOperationError(this.getNode(), '[HTTP-028] Invalid Secret Mode.');
		}

		const signal = this.getExecutionCancelSignal?.();
		const returnItems: INodeExecutionData[] = [];

		for (let i = 0; i < items.length; i++) {
			let failureCode = 'HTTP-031';
			let secretsToRedact: string[] = [];
			let bodyPayload: Buffer | Readable | undefined;
			try {
				signal?.throwIfAborted();
				let secretsMap: Record<string, string> = {};
				if (secretMode !== 'none') {
					failureCode = 'HTTP-029';
					const creds = await this.getCredentials(credentialName, i);
					secretsMap = parseSecretsMap(creds.secrets);
					secretsToRedact = expandSecretsForRedaction(secretsMap);
					failureCode = 'HTTP-031';
				}

				const method = String(this.getNodeParameter('method', i, 'GET')).toUpperCase();
				const rawUrl = this.getNodeParameter('url', i, '');
				if (typeof rawUrl !== 'string') {
					throw new NodeFailure('HTTP-016', 'URL is not a valid HTTP/HTTPS URL.');
				}

				let selectedSecret: string | undefined;
				if (
					secretMode === 'bearer' ||
					secretMode === 'header' ||
					secretMode === 'query' ||
					secretMode === 'basic'
				) {
					const rawSecretKey = this.getNodeParameter('secretKey', i, '');
					selectedSecret = resolveSecretValue(secretsMap, rawSecretKey);
				}

				const encode = this.getNodeParameter('options.encodeUrlPlaceholders', i, true);
				const wholeUrl = /^\{\{secret(?::[^}\r\n]+)?\}\}$/.test(rawUrl.trim());
				const resolvedUrlStr = secretMode === 'none' ? rawUrl : substituteSecretPlaceholders(
					rawUrl, secretsMap, selectedSecret, encode && !wholeUrl ? encodeURIComponent : undefined,
				);
				const parsedUrl = validateHttpUrl(resolvedUrlStr);

				if (this.getNodeParameter('sendQuery', i, false)) {
					for (const pair of getFixedCollectionPairs(this, 'queryParameters', i)) {
						const rawName = typeof pair.name === 'string' ? pair.name.trim() : '';
						if (!rawName) continue;
						const name =
							secretMode === 'none'
								? rawName
								: substituteSecretPlaceholders(rawName, secretsMap, selectedSecret);
						const rawVal = pair.value !== undefined && pair.value !== null ? String(pair.value) : '';
						const val =
							secretMode === 'none'
								? rawVal
								: substituteSecretPlaceholders(rawVal, secretsMap, selectedSecret);
						parsedUrl.searchParams.append(name, val);
					}
				}

				const headers: Record<string, string> = {};
				const sensitiveHeaders: string[] = [];
				if (this.getNodeParameter('sendHeaders', i, false)) {
					for (const pair of getFixedCollectionPairs(this, 'headerParameters', i)) {
						const rawName = typeof pair.name === 'string' ? pair.name.trim() : '';
						if (!rawName) continue;
						const name =
							secretMode === 'none'
								? rawName
								: substituteSecretPlaceholders(rawName, secretsMap, selectedSecret);
						const rawVal = pair.value !== undefined && pair.value !== null ? String(pair.value) : '';
						const val =
							secretMode === 'none'
								? rawVal
								: substituteSecretPlaceholders(rawVal, secretsMap, selectedSecret);
						if (secretMode !== 'none' && (rawName.includes('{{secret') || rawVal.includes('{{secret'))) {
							sensitiveHeaders.push(name);
						}
						setHeaderCaseInsensitive(headers, name, val);
					}
				}

				// Inject selected secret according to secretMode
				if (secretMode === 'bearer' && selectedSecret !== undefined) {
					setHeaderCaseInsensitive(headers, 'Authorization', `Bearer ${selectedSecret}`);
				} else if (secretMode === 'header' && selectedSecret !== undefined) {
					const headerName = (this.getNodeParameter('secretHeaderName', i, 'X-API-Key') as string).trim();
					if (!headerName) {
						throw new NodeFailure('HTTP-021', 'Header Name must not be empty.');
					}
					sensitiveHeaders.push(headerName);
					setHeaderCaseInsensitive(headers, headerName, selectedSecret);
				} else if (secretMode === 'query' && selectedSecret !== undefined) {
					const queryName = (this.getNodeParameter('secretQueryName', i, 'api_key') as string).trim();
					if (!queryName) {
						throw new NodeFailure('HTTP-022', 'Query Parameter Name must not be empty.');
					}
					parsedUrl.searchParams.set(queryName, selectedSecret);
				} else if (secretMode === 'basic' && selectedSecret !== undefined) {
					const username = this.getNodeParameter('secretBasicUsername', i, '') as string;
					const combined =
						username.length > 0 ? `${username}:${selectedSecret}` : selectedSecret;
					const encoded = Buffer.from(combined, 'utf8').toString('base64');
					secretsToRedact = expandSecretsForRedaction(secretsMap, [combined, encoded]);
					setHeaderCaseInsensitive(headers, 'Authorization', `Basic ${encoded}`);
				}

				// Build request body
				let contentLength: number | undefined;
				let sensitiveBody = false;
				const substituteBody = (text: string): string => {
					if (secretMode === 'none') return text;
					return substituteSecretPlaceholders(text, secretsMap, selectedSecret, (value) => {
						sensitiveBody = true;
						return value;
					});
				};
				if (this.getNodeParameter('sendBody', i, false)) {
					const contentType = this.getNodeParameter('contentType', i, 'json') as string;
					if (contentType === 'json') {
						const specifyBody = this.getNodeParameter('specifyBody', i, 'json') as string;
						let payload: unknown;
						if (specifyBody === 'keypair') {
							const obj: Record<string, unknown> = {};
							for (const pair of getFixedCollectionPairs(this, 'bodyParameters', i)) {
								const rawName = typeof pair.name === 'string' ? pair.name.trim() : '';
								if (!rawName) continue;
								const name = substituteBody(rawName);
								const rawVal = pair.value !== undefined && pair.value !== null ? String(pair.value) : '';
								setBodyField(obj, name, substituteBody(rawVal));
							}
							payload = obj;
						} else {
							const rawJson = this.getNodeParameter('jsonBody', i, '{}');
							let parsed: unknown;
							if (typeof rawJson === 'string') {
								try {
									parsed = JSON.parse(rawJson);
								} catch {
									throw new NodeFailure('HTTP-023', 'JSON body is not valid JSON.');
								}
							} else {
								parsed = rawJson;
							}
							payload =
								secretMode === 'none'
									? parsed
									: substituteJsonDeep(parsed, substituteBody);
						}
						bodyPayload = Buffer.from(JSON.stringify(payload), 'utf8');
						if (!hasHeaderCaseInsensitive(headers, 'content-type')) {
							headers['Content-Type'] = 'application/json';
						}
					} else if (contentType === 'form-urlencoded') {
						const formParams = new URLSearchParams();
						for (const pair of getFixedCollectionPairs(this, 'formParameters', i)) {
							const rawName = typeof pair.name === 'string' ? pair.name.trim() : '';
							if (!rawName) continue;
							const name = substituteBody(rawName);
							const rawVal = pair.value !== undefined && pair.value !== null ? String(pair.value) : '';
							const val = substituteBody(rawVal);
							formParams.append(name, val);
						}
						bodyPayload = Buffer.from(formParams.toString(), 'utf8');
						if (!hasHeaderCaseInsensitive(headers, 'content-type')) {
							headers['Content-Type'] = 'application/x-www-form-urlencoded';
						}
					} else if (contentType === 'raw') {
						const rawText = String(this.getNodeParameter('body', i, ''));
						const resolvedText = substituteBody(rawText);
						bodyPayload = Buffer.from(resolvedText, 'utf8');
						const rawContentType = (
							this.getNodeParameter('rawContentType', i, 'text/plain') as string
						).trim();
						if (rawContentType && !hasHeaderCaseInsensitive(headers, 'content-type')) {
							headers['Content-Type'] = rawContentType;
						}
					} else if (contentType === 'binaryData') {
						const fieldName = (
							this.getNodeParameter('inputDataFieldName', i, 'data') as string
						).trim();
						if (!fieldName) {
							throw new NodeFailure('HTTP-024', 'Input Binary Field must not be empty.');
						}
						const metadata = this.helpers.assertBinaryData(i, fieldName);
						if (metadata.bytes !== undefined && Number.isSafeInteger(metadata.bytes) && metadata.bytes >= 0) {
							contentLength = metadata.bytes;
						}
						bodyPayload = metadata.id
							? await this.helpers.getBinaryStream(metadata.id)
							: await this.helpers.getBinaryDataBuffer(i, fieldName);
						if (metadata.mimeType && !hasHeaderCaseInsensitive(headers, 'content-type')) {
							headers['Content-Type'] = metadata.mimeType;
						}
					}
				}

				const timeoutMs = parseOptionalTimeoutSeconds(
					this.getNodeParameter('options.timeout', i, 30),
					'Timeout (Seconds)',
				);
				const ignoreSslIssues = Boolean(
					this.getNodeParameter('options.allowUnauthorizedCerts', i, false),
				);
				const followRedirects = Boolean(
					this.getNodeParameter('options.followRedirects', i, true),
				);
				const rawMaxRedirects = this.getNodeParameter('options.maxRedirects', i, 5);
				const maxRedirects =
					typeof rawMaxRedirects === 'number' && Number.isFinite(rawMaxRedirects)
						? Math.max(0, Math.floor(rawMaxRedirects))
						: 5;
				const responseFormat = this.getNodeParameter(
					'options.responseFormat',
					i,
					'autodetect',
				) as string;
				const fullResponse = Boolean(this.getNodeParameter('options.fullResponse', i, false));
				const includeErrorBody = Boolean(
					this.getNodeParameter('options.includeErrorBodyOnError', i, false),
				);
				const ignoreResponseCode = Boolean(
					this.getNodeParameter('options.ignoreResponseCode', i, false),
				);

				const outputField = responseFormat === 'file'
					? (this.getNodeParameter('options.outputPropertyName', i, 'data') as string).trim() || 'data'
					: 'data';

				failureCode = 'HTTP-030';
				const response = await executeHttpRequest({
					method,
					url: parsedUrl.toString(),
					headers,
					body: bodyPayload,
					contentLength,
					sensitiveBody,
					signal,
					timeoutMs,
					ignoreSslIssues,
					followRedirects,
					maxRedirects,
					sensitiveHeaders,
					streamResponse: responseFormat === 'file',
					ignoreResponseCode,
				});

				failureCode = 'HTTP-031';
				if (response.statusCode >= 400 && !ignoreResponseCode) {
					const rawBodyText = response.body.toString('utf8');
					throw new NodeFailure(
						response.statusCode < 500 ? 'HTTP-025' : 'HTTP-026',
						buildHttpStatusErrorMessage(
							response.statusCode,
							response.statusMessage,
							rawBodyText,
							includeErrorBody,
							secretsToRedact,
						),
					);
				}

				const redactedHeaders = redactJsonValue(
					response.headers,
					secretsToRedact,
				) as IDataObject;

				if (responseFormat === 'file') {
					const contentTypeHeader = response.headers['content-type'];
					const rawMimeType = Array.isArray(contentTypeHeader)
						? contentTypeHeader[0]
						: contentTypeHeader;
					const mimeType = rawMimeType && redactSecrets(rawMimeType, secretsToRedact) !== rawMimeType
						? 'application/octet-stream'
						: rawMimeType;
					let prepared;
					try {
						prepared = await this.helpers.prepareBinaryData(
							response.stream ?? response.body,
							undefined,
							mimeType,
						);
					} catch (err) {
						const failure = response.streamFailure?.() ?? err;
						response.abortStream?.();
						throw failure;
					}
					returnItems.push({
						json: fullResponse
							? {
									statusCode: response.statusCode,
									statusMessage: redactSecrets(response.statusMessage, secretsToRedact),
									headers: redactedHeaders,
								}
							: {},
						binary: {
							[outputField]: prepared,
						},
						pairedItem: { item: i },
					});
					continue;
				}

				const rawBodyText = response.body.toString('utf8');

				let parsedData: unknown;
				if (responseFormat === 'text') {
					parsedData = redactSecrets(rawBodyText, secretsToRedact);
				} else if (responseFormat === 'json') {
					try {
						parsedData = redactJsonValue(JSON.parse(rawBodyText), secretsToRedact);
					} catch {
						throw new NodeFailure('HTTP-027', 'Response body is not valid JSON.');
					}
				} else {
					// autodetect
					const trimmed = rawBodyText.trim();
					if (trimmed.length === 0) {
						parsedData = {};
					} else {
						try {
							parsedData = redactJsonValue(JSON.parse(trimmed), secretsToRedact);
						} catch {
							parsedData = redactSecrets(rawBodyText, secretsToRedact);
						}
					}
				}

				let jsonOut: IDataObject;
				if (fullResponse) {
					jsonOut = {
						statusCode: response.statusCode,
						statusMessage: redactSecrets(response.statusMessage, secretsToRedact),
						headers: redactedHeaders,
						data: parsedData as IDataObject,
					};
				} else if (
					parsedData !== null &&
					typeof parsedData === 'object' &&
					!Array.isArray(parsedData)
				) {
					jsonOut = parsedData as IDataObject;
				} else {
					jsonOut = { data: parsedData as IDataObject };
				}

				returnItems.push({
					json: jsonOut,
					pairedItem: { item: i },
				});
			} catch (error) {
				if (bodyPayload && !Buffer.isBuffer(bodyPayload)) bodyPayload.destroy();
				if (signal?.aborted) {
					throw new NodeOperationError(this.getNode(), '[HTTP-035] Execution cancelled.', { itemIndex: i });
				}
				const message = failureCode === 'HTTP-029' && !(error instanceof NodeFailure)
					? 'Could not load HTTP+ Secrets.'
					: sanitizeErrorMessage(error, secretsToRedact);
				const safeMessage = formatFailure(error, message, failureCode);
				if (this.continueOnFail()) {
					returnItems.push({
						json: {
							error: safeMessage,
						},
						pairedItem: { item: i },
					});
					continue;
				}
				throw new NodeOperationError(this.getNode(), safeMessage, { itemIndex: i });
			}
		}

		return [returnItems];
	}
}
