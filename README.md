# Helmian Guard Browser Extension 🛡️

> **Universal Browser Extension for In-Line AI Defense & Provenance Inspection**  
> Extension Manifest: **v1.3.2** · Package: **v1.3.2** · **337 / 337 Tests Passing**  
> Licensed under the [Business Source License 1.1](LICENSE) · Free for personal use and internal self-hosting · Converts to **MPL-2.0** on **November 30, 2030**.

Helmian Guard runs locally in Chrome, Brave, Edge, and Firefox. It sits directly in-line between the user and frontier AI web apps (ChatGPT, Claude, Gemini, Grok), intercepting prompt injection payloads, redacting private keys before submission, blocking destructive terminal execution, and displaying verified evidence badges on search results.

---

## 📦 Installation

### Pre-Built Packages
- Chromium (Chrome, Edge, Brave): [Download ZIP](https://helmian.cloud/downloads/helmian-guard-chromium-v1.1.0.zip)
- Firefox: [Download ZIP](https://helmian.cloud/downloads/helmian-guard-firefox-v1.1.0.zip)

1. Open your browser's extension management page (`chrome://extensions` or `about:debugging`).
2. Enable **Developer mode** toggle.
3. Click **Load unpacked** and select the extension directory.

---

## ⚡ Core Capabilities

- **In-Line Prompt Injection Shield:** Scans and defuses instruction overrides before submission to LLM chats.
- **Outbound Secret Redaction:** Intercepts API keys, private tokens, and credentials in flight.
- **Destructive Execution Barrier:** Blocks dangerous terminal/shell execution (`rm -rf`, `DROP TABLE`, `git push --force`).
- **Live Unsourced Claim Detection:** Flags hallucinated or ungrounded assertions in real-time model streaming responses.
- **PC Approvals Doorbell:** Direct desktop doorbell window for approving or denying privileged agent actions.
- **Browser control for Helmian and Scribe Hands (1.2.0, off by default):** lets the Hands spoke on your PC drive this signed-in browser for your AI helpers. See [Browser control](#-browser-control-helmian-hands) below.

---

## 🖱️ Browser control (Helmian Hands)

Guard 1.2.0 adds a separate channel, next to the AutoNudge doorbell and independent of it, that lets the Helmian Hands or Scribe Hands spoke on your PC use this browser through their Hands `browser_*` tools. Scribe uses its own `com.scribe.browser` native host and `scribe:browser-*` message namespace; it does not share the Helmian spoke or session file.

- **Off by default.** Turn it on in the popup under *Browser control*, then add each site the AIs may use (Chrome asks for that site's permission when you add it). Every other site is invisible to it: `browser_tabs` only names tabs on allowed sites.
- **Reading needs no click:** list tabs, read a page (visible text, an interactive-element tree with selectors, or matching elements), wait for an element, picture the visible tab.
- **Changing needs your Allow:** focus a tab, navigate, click and type each go through an Executive Guard approval first. The spoke re-verifies the signed approval and Guard refuses a changing command that arrives without one, or whose tab has moved to a different site than the card showed.
- **Nothing posts without the text on the card:** a click on anything that looks like Post/Reply/Send/Submit/Publish is refused unless the call carries `postText`, and if the page's text fields hold anything, one of them must be exactly that text.
- **Several sites at once (1.3.0):** paste a comma- or newline-separated list into the box under *Allow site* and press *Allow all listed sites* (each entry is checked exactly like a single add; one bad entry adds nothing), or press *Add the 5 AI sites* (claude.ai, chatgpt.com, gemini.google.com, grok.com, chat.mistral.ai). Adding sites never turns browser control on.
- **Never:** password, one-time-code or payment field values (not read, not typed into), cookies (no cookies permission), or credential-shaped text in anything returned (scrubbed). The one exception is vault sign-in below.
- **Vault sign-in (1.3.0, its own switch, off by default):** with *Let AIs sign in from the vault* on, the Hands tool `browser_sign_in` can fill the login form of an allowed site that has an entry in the Helmian vault. Each fill waits for your Allow; Guard looks at the form first, then asks the spoke for the credential just-in-time over this same native channel (`helmian:browser-credential-request` / `helmian:browser-credential`), fills once, wipes its copy, and returns only which fields it filled. It never presses Sign in (that is a separate approved click), and it stops when the page shows a 2-step code prompt or a captcha so you finish those by hand. Passwords are never shown, saved, logged or returned, and no cookies are read or exported.
- **Wiring:** Helmian uses `com.helmian.browser` / `helmian:browser-*`; Scribe uses `com.scribe.browser` / `scribe:browser-*`. Each native host is registered separately and connects only to its own local spoke. Code: `background/browser-control.js`, `content/browser-page.js` (injected only on demand), `popup/browser-control-panel.js`.

---

## 🏛️ Open Core & Enterprise Edition (`ee/`)

Following the GitLab open-core model, Helmian Guard core is fully functional, open, and free for personal use and internal self-hosting. Enterprise fleet capabilities are isolated in [`ee/`](ee/):

| Capability | Community Core (BSL 1.1) | Enterprise Edition (EE) |
|---|---|---|
| **License & Deployment** | ✅ **Free for personal use & internal self-hosting** | 💼 Commercial enterprise fleet license |
| **In-Browser Command Gating** | ✅ Real-time interception of destructive shell/SQL | ✅ Included |
| **Unsourced Claim Detection** | ✅ Flags ungrounded / hallucinated model assertions | ✅ Included |
| **Secret Redaction** | ✅ In-flight redaction of API keys & credentials | ✅ Included |
| **PC Approvals Doorbell** | ✅ Included (`popup/approvals-window.html`) | ✅ Included |
| **Centralized Fleet Policy Push**| ❌ Local extension settings only | ✅ [`ee/src/managed-policy-sync.mjs`](ee/src/managed-policy-sync.mjs) |
| **Corporate SIEM & Splunk Stream**| ❌ Local browser storage only | ✅ Cloud Multi-Tenant Postgres / Syslog |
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

For enterprise licensing and fleet management, contact [support@helmian.cloud](mailto:support@helmian.cloud) or visit [https://helmian.cloud/pricing](https://helmian.cloud/pricing).
