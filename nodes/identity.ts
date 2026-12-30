// Both the node and its credential load the identity of the installed package.
const dev = require('../../package.json').name === '@yrmuq/n8n-nodes-http-plus-dev';

export const nodeName = dev ? 'httpPlusDev' : 'httpPlus';
export const displayName = dev ? 'HTTP+ dev' : 'HTTP+';
export const credentialName = dev ? 'httpPlusSecretsDev' : 'httpPlusSecrets';
export const credentialLabel = dev ? 'HTTP+ Secrets dev' : 'HTTP+ Secrets';
