import { credentialLabel, credentialName } from '../nodes/identity';
import type { ICredentialType, INodeProperties } from 'n8n-workflow';

/**
 * Credential storing a JSON dictionary (`alias -> token`) whose leaf values are
 * redacted individually by n8n (`redactJsonLeaves: true`).
 */
export class HttpPlusSecrets implements ICredentialType {
	name = credentialName;

	displayName = credentialLabel;

	icon = 'file:httpPlusSecrets.svg' as const;

	documentationUrl = 'https://github.com/yrmuq/n8n-nodes-http-plus#readme';

	properties: INodeProperties[] = [
		{
			displayName: 'Secrets',
			name: 'secrets',
			type: 'json',
			typeOptions: {
				redactJsonLeaves: true,
			},
			default: '{}',
			required: true,
			placeholder: '{\n  "alerts": "token-1",\n  "films": "token-2"\n}',
			description:
				'JSON object mapping aliases to tokens ({"alias": "token"}). Alias keys remain visible while saved token values are masked as ***. Use at least four characters for reliable masking inside text.',
		},
	];
}
