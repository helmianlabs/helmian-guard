// Prompt/paste secret & PII scanner tests:
// Plain email addresses are NOT flagged or blocked when pasted/sent to an AI chat,
// while real secrets (API keys, tokens, passwords, private keys, credit cards) and
// sensitive PII (SSNs) remain strictly blocked/flagged.

import test from 'node:test';
import assert from 'node:assert/strict';

import { loadContentScript } from '../test-support/load-content-script.mjs';
import { evaluateLocal } from '../background/local-policy.js';

const { HelmionSanitize } = await loadContentScript('content/sanitize.js');

test('plain email addresses are not flagged or blocked on paste or send', () => {
  for (const sample of [
    'troy@dairyforge.com',
    'Email john.doe+billing@gmail.com and support@helmian.cloud about the invoice.',
    'From: alice@company.io <alice@company.io>',
  ]) {
    const res = HelmionSanitize.scan(sample);
    assert.equal(res.found, false, `unexpectedly flagged: ${sample} -> ${JSON.stringify(res.signals)}`);
    assert.equal(res.hasPii, false);
    assert.equal(res.hasSecrets, false);
    assert.deepEqual(Array.from(res.signals), []);
    assert.equal(res.redacted, sample);

    const pasteDecision = evaluateLocal({ kind: 'prompt.paste', riskSignals: res.signals });
    assert.equal(pasteDecision.verdict, 'allow');
    const sendDecision = evaluateLocal({ kind: 'prompt.send', riskSignals: res.signals });
    assert.equal(sendDecision.verdict, 'allow');
  }
});

test('real secrets (API keys, tokens, passwords, private keys, credit cards) are still strictly blocked', () => {
  const cases = [
    ['OpenAI/Anthropic key', 'Here is sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz123456', 'secret:api_key'],
    ['GitHub token', 'Use ghp_1234567890abcdef1234567890abcdef1234', 'secret:api_key'],
    ['Bearer token', 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_tokenval', 'secret:bearer_token'],
    ['Password assignment', 'password=SuperSecret99!', 'secret:secret_assignment'],
    ['DB connection string', 'postgres://admin:RealPass99@db.prod.internal:5432/app', 'secret:connection_string'],
    ['Private key', '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----', 'secret:private_key'],
    ['Credit card (valid Luhn)', 'Card 4532 0151 1283 0366', 'secret:credit_card'],
  ];

  for (const [label, sample, expectedSignal] of cases) {
    const res = HelmionSanitize.scan(sample);
    assert.equal(res.found, true, `${label} should be flagged`);
    assert.equal(res.hasSecrets, true, `${label} should be classed as secret`);
    assert.ok(res.signals.includes(expectedSignal), `${label} expected ${expectedSignal}, got ${JSON.stringify(res.signals)}`);
    const decision = evaluateLocal({ kind: 'prompt.paste', riskSignals: res.signals });
    assert.equal(decision.verdict, 'deny', `${label} must be denied`);
  }
});

test('SSNs are still flagged and require approval', () => {
  for (const sample of ['My SSN is 123-45-6789', 'SSN: 123 45 6789']) {
    const res = HelmionSanitize.scan(sample);
    assert.equal(res.found, true);
    assert.equal(res.hasPii, true);
    assert.ok(res.signals.includes('pii:ssn'));
    const decision = evaluateLocal({ kind: 'prompt.paste', riskSignals: res.signals });
    assert.equal(decision.verdict, 'ask');
  }
});
