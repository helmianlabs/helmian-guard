# Helmian Guard Enterprise Edition (EE)

Helmian Guard Enterprise Edition provides centralized fleet policy management, remote compliance auditing, and managed organization-wide browser extension deployment for companies.

---

## 🏛️ Architecture & Extensions

```text
       ┌─────────────────────────────────────────────────────────────┐
       │           Helmian Guard Core (Community / BSL 1.1)          │
       │   - In-Browser Prompt Injection & Destructive Command Gate  │
       │   - Live Unsourced Claim & Hallucination Detector           │
       │   - Real-Time Model Stream Inspection & Redaction           │
       │   - PC Approvals Window & Local Policy Enforcement          │
       └──────────────┬───────────────────────────────┬──────────────┘
                      │                               │
                      ▼                               ▼
       ┌──────────────────────────────┐┌─────────────────────────────┐
       │ ee/src/managed-policy-sync   ││  Centralized Fleet Hub      │
       │   - Remote Policy Push       ││  - Employee Browser Health  │
       │   - Enterprise Domain Gating ││  - Incident Aggregation     │
       │   - Corporate Blacklists     ││  - Multi-Tenant SCIM / SSO  │
       └──────────────────────────────┘└─────────────────────────────┘
```

### 1. Managed Fleet Policy Sync (`ee/src/managed-policy-sync.mjs`)
Allows enterprise security operations teams to centrally configure, deploy, and enforce custom LLM provider policies, compliance rules, and risk thresholds across all employee Chrome and Firefox installations.

### 2. Centralized Incident Reporting & Compliance Audit Stream
Aggregates intercepted prompt injection attempts, destructive command blocks, and data exfiltration alerts from across the company into a unified enterprise compliance stream.

---

## ⚖️ Community Core vs. Enterprise Edition

| Capability | Community Core (BSL 1.1) | Enterprise Edition (EE) |
|---|---|---|
| **License & Deployment** | ✅ **Free for personal use & internal self-hosting** | 💼 Commercial enterprise fleet license |
| **In-Browser Command Gating** | ✅ Real-time interception of destructive shell/SQL | ✅ Included |
| **Unsourced Claim Detection** | ✅ Flags ungrounded / hallucinated model assertions | ✅ Included |
| **Secret Redaction** | ✅ In-flight redaction of API keys & credentials | ✅ Included |
| **PC Approvals Doorbell** | ✅ Included (`popup/approvals-window.html`) | ✅ Included |
| **Centralized Fleet Policy Push**| ❌ Local extension settings only | ✅ [`ee/src/managed-policy-sync.mjs`](ee/src/managed-policy-sync.mjs) |
| **Commercial SaaS Hosting** | ❌ Restricted under BSL 1.1 | ✅ Authorized |
| **Dedicated Support & SLA** | GitHub Issues | 99.99% SLA & 24/7 Response |

---

## 💳 Enterprise Pricing

| Tier | Price | Model | Highlights |
|---|---|---|---|
| **Community Edition** | **$0 / Free** | Personal / Self-Hosted | Full browser extension (Chrome MV3 + Firefox), BSL 1.1 grant, 240+ test suite. |
| **Business Starter** | **$199 / mo** | Cloud / Managed | Up to 10 managed browsers, centralized alert dashboard, email support. |
| **Business Pro** | **$499 / mo** | Cloud / Managed | Up to 50 managed browsers, automated fleet policy sync, Slack support. |
| **Enterprise Edition** | **From $1,999 / mo** | Enterprise Fleet | Unlimited managed browsers, custom policy server, dedicated SLA. |

For enterprise licensing, contact [support@helmian.cloud](mailto:support@helmian.cloud) or visit [https://helmian.cloud/pricing](https://helmian.cloud/pricing).
