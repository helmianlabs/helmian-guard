// Helmian Guard Enterprise Edition (EE) - Managed Fleet Policy Synchronizer
// (c) 2026 DairyForge LLC / Helmian Labs. Enterprise License Required.

/**
 * Enterprise Fleet Policy Synchronizer.
 * Fetches organization-wide security rules, compliance boundaries, and LLM provider policies
 * from the company's central Helmian Cloud or self-hosted gateway and caches them locally
 * for the browser extension.
 */
export class ManagedFleetPolicySync {
  constructor({
    policyEndpoint = process.env.GUARD_EE_POLICY_ENDPOINT || 'https://helmian.cloud/api/v1/guard/policies',
    orgKey = process.env.GUARD_EE_LICENSE_KEY,
    logger = console
  } = {}) {
    this.policyEndpoint = policyEndpoint;
    this.orgKey = orgKey;
    this.logger = logger;
    this.cachedPolicy = null;
  }

  /**
   * Pull active enterprise policy manifest.
   */
  async fetchActivePolicy() {
    if (!this.orgKey) {
      this.logger.warn('[Helmian Guard EE] Managed policy sync skipped: No GUARD_EE_LICENSE_KEY set.');
      return { ok: false, reason: 'NO_LICENSE_KEY' };
    }

    try {
      const res = await fetch(this.policyEndpoint, {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${this.orgKey}`,
          'Accept': 'application/json'
        }
      });

      if (!res.ok) {
        throw new Error(`Policy endpoint returned HTTP ${res.status}`);
      }

      this.cachedPolicy = await res.json();
      return { ok: true, policy: this.cachedPolicy };
    } catch (err) {
      this.logger.error(`[Helmian Guard EE] Policy fetch failed: ${err.message}`);
      return { ok: false, error: err.message };
    }
  }

  /**
   * Evaluate whether an action is prohibited by the enterprise fleet policy.
   */
  isActionPermitted(actionName, { domain, commandText }) {
    if (!this.cachedPolicy) {
      // Default open if no managed policy is cached
      return { permitted: true };
    }

    const blockedDomains = this.cachedPolicy.blockedDomains || [];
    if (domain && blockedDomains.includes(domain)) {
      return { permitted: false, reason: 'DOMAIN_BLOCKED_BY_ENTERPRISE_POLICY', domain };
    }

    return { permitted: true };
  }
}
