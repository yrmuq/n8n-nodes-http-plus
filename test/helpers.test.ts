import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { CREDENTIAL_BLANKING_VALUE } from 'n8n-workflow';
import {
	buildHttpStatusErrorMessage,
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
});
