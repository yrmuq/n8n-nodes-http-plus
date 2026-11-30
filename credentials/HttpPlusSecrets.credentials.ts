import type { ICredentialType, INodeProperties } from 'n8n-workflow';

/**
 * Credential storing a masked dictionary of named secrets (`JSON` object or
 * `KEY=VALUE` lines/semicolon pairs) resolved dynamically by key at runtime.
 */
export class HttpPlusSecrets implements ICredentialType {
	name = 'httpPlusSecrets';

	displayName = 'HTTP+ Secrets';

	icon = 'file:httpPlusSecrets.svg' as const;

	documentationUrl = 'httprequest';

	properties: INodeProperties[] = [
		{
			displayName: 'Secrets',
			name: 'secrets',
			type: 'string',
			typeOptions: {
				password: true,
			},
			default: '',
			required: true,
			placeholder: '{"alerts":"token1","backups":"token2"} or alerts=token1;backups=token2',
			description:
				'Encrypted secret map in JSON ({"key":"value"}) or KEY=VALUE format (separated by newlines or ";"). Keys are selected in HTTP+ without exposing values.',
		},
	];
}
