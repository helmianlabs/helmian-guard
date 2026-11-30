// ee/test/ee.test.mjs
// Verification for Helmian Guard Enterprise Edition modules
import assert from 'node:assert/strict';
import test from 'node:test';
import { ManagedFleetPolicySync } from '../src/managed-policy-sync.mjs';

test('Helmian Guard EE: ManagedFleetPolicySync handles missing license key gracefully', async () => {
  const sync = new ManagedFleetPolicySync({ orgKey: null });
  const res = await sync.fetchActivePolicy();
  assert.equal(res.ok, false);
  assert.equal(res.reason, 'NO_LICENSE_KEY');
});

test('Helmian Guard EE: ManagedFleetPolicySync evaluates domain restrictions', () => {
  const sync = new ManagedFleetPolicySync({ orgKey: 'test-key' });
  sync.cachedPolicy = {
    blockedDomains: ['unapproved-ai.internal', 'data-leak-site.org']
  };

  const allowed = sync.isActionPermitted('navigate', { domain: 'claude.ai' });
  assert.equal(allowed.permitted, true);

  const blocked = sync.isActionPermitted('navigate', { domain: 'unapproved-ai.internal' });
  assert.equal(blocked.permitted, false);
  assert.equal(blocked.reason, 'DOMAIN_BLOCKED_BY_ENTERPRISE_POLICY');
});
