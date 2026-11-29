# Helmian Guard Browser Extension 🛡️

> **Universal Browser Extension for In-Line AI Defense & Provenance Inspection**
> Version: **1.0.0** · 279/279 Tests Passing
> Licensed under the [Business Source License 1.1](LICENSE) · Converts to **MPL-2.0** on **July 29, 2030**.

Helmian Guard runs locally in Chrome, Brave, Edge, and Firefox. It sits directly in-line between the user and frontier AI web apps (ChatGPT, Claude, Gemini, Grok), intercepting prompt injection payloads, redacting private keys before submission, and displaying verified evidence badges on search results.

---

## 📦 Direct 1-Click Installation

1. Download the latest release package:
   - Direct download: [**helmian-guard-v1.0.0.zip**](https://helmian.cloud/download/helmian-guard-v1.0.0.zip)
2. Open your browser's extension page (`chrome://extensions` or `edge://extensions`).
3. Enable **Developer mode** (top right toggle).
4. Click **Load unpacked** and select the unzipped `helmian-guard` folder.

---

## ⚡ Core Capabilities

- **In-Line Prompt Injection Shield:** Scans and defuses instruction overrides before submission to LLM chats.
- **Outbound Secret Redaction:** Intercepts API keys, private tokens, and passwords in flight using Shannon entropy heuristics.
- **Veritas Evidence Badges:** Overlays cryptographic SHA-256 provenance cards on disputed claims across Google Search and AI responses.
- **Destructive Execution Barrier:** Blocks dangerous command execution (`rm -rf`, `DROP TABLE`, `git push --force`).

---

## ⚖️ Community Edition vs. Enterprise Edition (EE)

| Feature | Community Edition (BSL 1.1) | Enterprise Edition (EE) / Teams |
|---|---|---|
| **Personal Browser Defense** | ✅ Free forever | ✅ Included |
| **All Supported Browsers (Chrome, Edge, Brave, Firefox)** | ✅ Included | ✅ Included |
| **In-Line Injection & Secret Protection** | ✅ Included | ✅ Organization-wide policy push |
| **Centralized Security Audit Stream** | ❌ Local SQLite / File only | ✅ Corporate SIEM / Splunk feed |
| **Multi-Seat Administrative Control** | ❌ Self-managed | ✅ Enterprise Active Directory / Okta |
| **License Auto-Conversion Date** | 📅 July 29, 2030 (MPL-2.0) | 🛡️ Commercial SLA & Indemnity |

For enterprise licensing and fleet management, contact [licensing@dairyforge.com](mailto:licensing@dairyforge.com).
