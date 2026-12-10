// Helmian Guard browser control: lets the Helmian Hands spoke on this PC drive
// this (already signed-in) browser for the user's AI helpers — list tabs, read
// a page, wait for an element, take a screenshot, and, only behind a human
// Executive Guard approval, focus a tab, navigate, click and type.
//
// A SEPARATE channel from AutoNudge. AutoNudge talks to the Spoke over the
// native host "com.helmian.spoke" with signed wake envelopes (spoke-wake.js);
// this module uses its own native host, "com.helmian.browser", its own
// message types (helmian:browser-*) and its own settings key. Nothing here
// reads or changes AutoNudge state.
//
// Who can command it: only the native host Chrome launches for this
// extension (the Hands spoke's local pipe sits behind it). Web pages and
// other extensions cannot reach it: there is no onMessageExternal, and the
// popup can only change settings.
//
// Safety (Troy's rules):
//   - OFF by default. Off until the user turns it on in the popup, and then
//     every host is off until the user adds it (Chrome also asks for that
//     host's permission at that moment).
//   - Read-only commands (tabs, read, wait, screenshot) run without an
//     approval. Changing commands (focus, navigate, click, type) are refused
//     unless the spoke says a verified Executive Guard approval came with
//     them; the spoke re-verifies the signed decision before it ever sends.
//   - Mutating commands name the site the approval card showed; if the tab
//     is somewhere else now, the command is refused.
//   - Never reads or returns password/one-time-code/payment field values,
//     never types into them, never touches cookies (no cookies permission),
//     and every returned text is scrubbed of credential shapes.
//
// Vault sign-in (fill_login) is the ONE narrow exception to "never touch
// password fields", behind its own toggle (vaultFill), OFF by default:
//   - only on a tab whose site is on the allowlist, only with a verified
//     Executive Guard approval for that exact site (like every change);
//   - the credential is fetched just-in-time from the Hands spoke over this
//     same native port (the spoke gets it from the runner's vault with a
//     single-use ticket bound to the approved job), used once to fill the
//     login form, and never stored, logged, or returned;
//   - never submits anything, and stops when the page shows a 2FA code
//     prompt or a captcha (the user finishes those by hand);
//   - no vault entry for the site -> nothing is filled.

export const BROWSER_NATIVE_HOST = 'com.helmian.browser';
export const SCRIBE_BROWSER_NATIVE_HOST = 'com.scribe.browser';
export const SCRIBE_BROWSER_MESSAGE_TYPES = Object.freeze({
  command: 'scribe:browser-command', result: 'scribe:browser-result', hello: 'scribe:browser-hello',
  credentialRequest: 'scribe:browser-credential-request', credential: 'scribe:browser-credential',
});
export const BROWSER_SETTINGS_KEY = 'helmian.browserControl.settings';
export const BROWSER_COMMAND_TYPE = 'helmian:browser-command';
export const BROWSER_RESULT_TYPE = 'helmian:browser-result';
export const BROWSER_HELLO_TYPE = 'helmian:browser-hello';
export const BROWSER_CREDENTIAL_REQUEST_TYPE = 'helmian:browser-credential-request';
export const BROWSER_CREDENTIAL_TYPE = 'helmian:browser-credential';
export const READ_OPS = Object.freeze(['tabs', 'read', 'wait', 'screenshot']);
export const ACT_OPS = Object.freeze(['focus', 'navigate', 'click', 'type']);
// Vault sign-in: changing, approval-gated like ACT_OPS, plus its own toggle.
export const VAULT_OPS = Object.freeze(['fill_login']);
/** The five AI chat sites Troy uses, for the popup's one-click preset. */
export const AI_SITE_PRESET = Object.freeze(['claude.ai', 'chatgpt.com', 'gemini.google.com', 'grok.com', 'chat.mistral.ai']);
const MAX_BULK_HOSTS = 100;
const CREDENTIAL_WAIT_MS = 30000;
const PAGE_SCRIPT = 'content/browser-page.js';
const MAX_TEXT = 60000;
const MAX_TYPE = 5000;

const DEFAULT_SETTINGS = Object.freeze({ enabled: false, vaultFill: false, hosts: {} });

// ─── Settings ────────────────────────────────────────────────────────────────

/** "https://www.X.com/home" -> "www.x.com"; null when it is not a usable host. */
export function normalizeHost(input) {
  let raw = String(input ?? '').trim().toLowerCase();
  if (!raw) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(raw)) raw = `https://${raw}`;
  let host;
  try { host = new URL(raw).hostname; } catch { return null; }
  host = host.replace(/\.$/, '');
  if (!host || host.length > 253) return null;
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) return null; // a dotted DNS name; no bare words, no IPv6
  if (/^\d+(\.\d+){3}$/.test(host)) return null; // no raw IPv4 addresses
  return host;
}

export function cleanSettings(raw) {
  const s = raw && typeof raw === 'object' ? raw : {};
  const hosts = {};
  for (const [h, v] of Object.entries(s.hosts && typeof s.hosts === 'object' ? s.hosts : {})) {
    const host = normalizeHost(h);
    if (!host) continue;
    hosts[host] = { enabled: v === true || v?.enabled === true, addedAt: typeof v?.addedAt === 'string' ? v.addedAt : null };
  }
  return { enabled: s.enabled === true, vaultFill: s.vaultFill === true, hosts };
}

/**
 * Split a pasted list ("x.com, linkedin.com\nhttps://www.youtube.com/") into
 * hosts, validated exactly like a single add (normalizeHost). Returns
 * { hosts: [unique valid hosts], invalid: [entries that are not website addresses] }.
 */
export function parseHostList(text) {
  const parts = String(text ?? '').split(/[\s,;]+/u).map((x) => x.trim()).filter(Boolean);
  const hosts = [];
  const invalid = [];
  for (const part of parts) {
    const h = normalizeHost(part);
    if (!h) { invalid.push(part.slice(0, 80)); continue; }
    if (!hosts.includes(h)) hosts.push(h);
  }
  return { hosts, invalid };
}

export async function getBrowserSettings(storage) {
  const got = await storage.get(BROWSER_SETTINGS_KEY);
  return cleanSettings(got ?? DEFAULT_SETTINGS);
}

export async function setBrowserSettings(storage, patch = {}) {
  const cur = await getBrowserSettings(storage);
  const next = { enabled: cur.enabled, vaultFill: cur.vaultFill, hosts: { ...cur.hosts } };
  if (typeof patch.enabled === 'boolean') next.enabled = patch.enabled;
  if (typeof patch.vaultFill === 'boolean') next.vaultFill = patch.vaultFill;
  if (patch.addHost != null) {
    const host = normalizeHost(patch.addHost);
    if (!host) throw new Error('That is not a website address (example: x.com)');
    next.hosts[host] = { enabled: true, addedAt: new Date().toISOString() };
  }
  if (patch.addHosts != null) {
    // Bulk add: every entry is checked the same way as a single add; one bad
    // entry refuses the whole batch so nothing half-applies.
    const list = Array.isArray(patch.addHosts) ? patch.addHosts : [];
    if (!list.length) throw new Error('No sites to add');
    if (list.length > MAX_BULK_HOSTS) throw new Error(`At most ${MAX_BULK_HOSTS} sites at a time`);
    const hosts = [];
    for (const raw of list) {
      const host = normalizeHost(raw);
      if (!host) throw new Error(`"${String(raw).slice(0, 80)}" is not a website address (example: x.com); nothing was added`);
      hosts.push(host);
    }
    const at = new Date().toISOString();
    for (const host of hosts) next.hosts[host] = { enabled: true, addedAt: next.hosts[host]?.addedAt || at };
  }
  if (patch.removeHost != null) {
    const host = normalizeHost(patch.removeHost);
    if (host) delete next.hosts[host];
  }
  if (patch.toggleHost && typeof patch.toggleHost === 'object') {
    const host = normalizeHost(patch.toggleHost.host);
    if (host && next.hosts[host]) next.hosts[host] = { ...next.hosts[host], enabled: patch.toggleHost.enabled === true };
  }
  const clean = cleanSettings(next);
  await storage.set(BROWSER_SETTINGS_KEY, clean);
  return clean;
}

/** The allowlist entry that covers this host ("x.com" covers "x.com" and "*.x.com"), or null. */
export function allowEntryFor(settings, host) {
  const h = normalizeHost(host);
  if (!h || !settings?.enabled) return null;
  for (const [entry, v] of Object.entries(settings.hosts || {})) {
    if (!v?.enabled) continue;
    if (h === entry || h.endsWith(`.${entry}`)) return entry;
  }
  return null;
}

export function originsForHost(host) {
  const h = normalizeHost(host);
  return h ? [`https://${h}/*`, `https://*.${h}/*`] : [];
}

/** Same site as approved? "x.com" approved matches a tab on x.com or www.x.com; nothing else. */
export function sameSite(approvedSite, tabHost) {
  const a = normalizeHost(approvedSite);
  const t = normalizeHost(tabHost);
  if (!a || !t) return false;
  return t === a || t.endsWith(`.${a}`) || a === `www.${t}`;
}

// ─── Credential scrubbing (applied to everything returned) ───────────────────

const CREDENTIAL_SHAPES = Object.freeze([
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/gu,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gu,
  /\b(?:sk-[A-Za-z0-9_-]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprse]-[A-Za-z0-9-]{12,}|AIza[0-9A-Za-z_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|rk|pk)_live_[0-9A-Za-z]{16,}|(?:sk|rk)_test_[0-9A-Za-z]{16,}|whsec_[A-Za-z0-9]{20,}|glpat-[0-9A-Za-z_-]{20}|xai-[A-Za-z0-9]{20,})\b/gu,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}/gu,
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@/]+:[^\s@/]+@/giu,
  /((?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|client[_ -]?secret|password|passwd|passcode|passphrase|secret)\s*[:=]\s*)[^\s,;"']+/giu,
  /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/gu,
  /\b\d{3}-\d{2}-\d{4}\b/gu,
]);

export function scrubCredentials(text) {
  let s = String(text ?? '');
  for (const re of CREDENTIAL_SHAPES) {
    s = s.replace(re, (m, prefix) => (typeof prefix === 'string' && /[:=]\s*$/.test(prefix) ? `${prefix}[REDACTED]` : '[REDACTED]'));
  }
  return s;
}

function scrubDeep(value, depth = 0) {
  if (depth > 6) return null;
  if (typeof value === 'string') return scrubCredentials(value);
  if (Array.isArray(value)) return value.map((v) => scrubDeep(v, depth + 1));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = k === 'dataUrl' ? v : scrubDeep(v, depth + 1);
    return out;
  }
  return value;
}

// ─── Command validation ──────────────────────────────────────────────────────

class CommandError extends Error {}

function int(v, name, { min = 0, max = Number.MAX_SAFE_INTEGER, required = true } = {}) {
  if (v == null && !required) return undefined;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new CommandError(`${name} must be an integer ${min}..${max}`);
  return n;
}

function text(v, name, max, { required = true } = {}) {
  if (v == null && !required) return undefined;
  if (typeof v !== 'string' || (required && !v.trim())) throw new CommandError(`${name} is required`);
  if (v.length > max) throw new CommandError(`${name} is longer than ${max} characters`);
  if (/\u0000/.test(v)) throw new CommandError(`${name} contains a NUL byte`);
  return v;
}

export function validateCommand(op, args = {}) {
  const a = args && typeof args === 'object' ? args : {};
  switch (op) {
    case 'tabs': return {};
    case 'read': {
      const mode = a.mode == null ? 'text' : String(a.mode);
      if (!['text', 'tree', 'selector'].includes(mode)) throw new CommandError('mode must be text, tree or selector');
      return {
        tabId: int(a.tabId, 'tabId'), mode,
        ...(a.site != null ? { site: text(a.site, 'site', 253) } : {}),
        ...(mode === 'selector' ? { selector: text(a.selector, 'selector', 500) } : {}),
        maxChars: int(a.maxChars ?? 20000, 'maxChars', { min: 200, max: MAX_TEXT }),
      };
    }
    case 'wait':
      return { tabId: int(a.tabId, 'tabId'), selector: text(a.selector, 'selector', 500), timeoutMs: int(a.timeoutMs ?? 10000, 'timeoutMs', { min: 100, max: 25000 }), ...(a.site != null ? { site: text(a.site, 'site', 253) } : {}) };
    case 'screenshot':
      return { tabId: int(a.tabId, 'tabId'), ...(a.site != null ? { site: text(a.site, 'site', 253) } : {}) };
    case 'focus':
      return { tabId: int(a.tabId, 'tabId'), site: text(a.site, 'site', 253) };
    case 'navigate': {
      const raw = text(a.url, 'url', 2048);
      let u;
      try { u = new URL(raw); } catch { throw new CommandError('url is not a valid URL'); }
      if (u.protocol !== 'https:') throw new CommandError('only https URLs can be opened');
      return { url: u.toString(), ...(a.tabId != null ? { tabId: int(a.tabId, 'tabId') } : {}) };
    }
    case 'click':
      return {
        tabId: int(a.tabId, 'tabId'), site: text(a.site, 'site', 253), selector: text(a.selector, 'selector', 500),
        label: text(a.label, 'label', 200), ...(a.postText != null ? { postText: text(a.postText, 'postText', MAX_TYPE) } : {}),
      };
    case 'type': {
      for (const key of ['submit', 'pressEnter']) {
        if (a[key] != null && typeof a[key] !== 'boolean') throw new CommandError(`${key} must be a boolean`);
      }
      if (a.submit != null && a.pressEnter != null && a.submit !== a.pressEnter) throw new CommandError('submit and pressEnter disagree; pass one of them');
      const submit = a.submit === true || a.pressEnter === true;
      return {
        tabId: int(a.tabId, 'tabId'), site: text(a.site, 'site', 253), selector: text(a.selector, 'selector', 500),
        text: text(a.text, 'text', MAX_TYPE), ...(a.clear === true ? { clear: true } : {}), ...(submit ? { submit: true } : {}),
      };
    }
    case 'fill_login':
      return { tabId: int(a.tabId, 'tabId'), site: text(a.site, 'site', 253) };
    default:
      throw new CommandError(`unknown browser command ${String(op)}`);
  }
}

// ─── Chrome helpers (all injectable for tests) ───────────────────────────────

function cb(fn) {
  return new Promise((resolve, reject) => {
    try {
      const r = fn((value) => {
        const err = globalThis.chrome?.runtime?.lastError;
        if (err) reject(new Error(err.message || String(err))); else resolve(value);
      });
      if (r && typeof r.then === 'function') r.then(resolve, reject);
    } catch (e) { reject(e); }
  });
}

export function chromeBrowserApi(chromeObj = globalThis.chrome) {
  return {
    queryTabs: () => cb((done) => chromeObj.tabs.query({}, done)),
    getTab: (tabId) => cb((done) => chromeObj.tabs.get(tabId, done)),
    updateTab: (tabId, props) => cb((done) => chromeObj.tabs.update(tabId, props, done)),
    createTab: (props) => cb((done) => chromeObj.tabs.create(props, done)),
    focusWindow: (windowId) => cb((done) => chromeObj.windows.update(windowId, { focused: true }, done)),
    captureVisible: (windowId) => cb((done) => chromeObj.tabs.captureVisibleTab(windowId, { format: 'jpeg', quality: 50 }, done)),
    hasOrigins: (origins) => cb((done) => chromeObj.permissions.contains({ origins }, done)),
    hasPermission: (name) => cb((done) => chromeObj.permissions.contains({ permissions: [name] }, done)),
    async runInPage(tabId, fnName, arg) {
      if (!chromeObj.scripting) throw new Error('the scripting permission is not granted; turn Browser control on again in the Guard popup');
      await chromeObj.scripting.executeScript({ target: { tabId, allFrames: false }, files: [PAGE_SCRIPT] });
      const [res] = await chromeObj.scripting.executeScript({
        target: { tabId, allFrames: false },
        func: (name, a) => globalThis.__helmianBrowserPage[name](a),
        args: [fnName, arg],
      });
      if (res && res.error) throw new Error(res.error.message || String(res.error));
      return res ? res.result : undefined;
    },
  };
}

function hostOf(url) {
  try { const u = new URL(String(url || '')); return u.protocol === 'https:' ? u.hostname : null; } catch { return null; }
}

// ─── The command handler ─────────────────────────────────────────────────────

/**
 * Run one command from the spoke. Never throws; always returns
 * { ok: true, result } or { ok: false, error }.
 */
export async function handleBrowserCommand(storage, msg, { api = chromeBrowserApi(), requestCredential = null } = {}) {
  try {
    const op = String(msg?.op || '');
    if (![...READ_OPS, ...ACT_OPS, ...VAULT_OPS].includes(op)) throw new CommandError(`unknown browser command ${op}`);
    const args = validateCommand(op, msg?.args);
    const settings = await getBrowserSettings(storage);
    if (!settings.enabled) throw new CommandError('Browser control is off in Helmian Guard. The user turns it on in the Guard popup (Browser control) and adds the sites the AI may use.');
    const mutating = ACT_OPS.includes(op) || VAULT_OPS.includes(op);
    if (VAULT_OPS.includes(op) && !settings.vaultFill) {
      throw new CommandError('Vault sign-in is off in Helmian Guard. The user turns it on in the Guard popup (Browser control > "Let AIs sign in from the vault"). Nothing was filled.');
    }
    if (mutating) {
      // The spoke only sends a changing command after it verified the signed
      // Executive Guard decision for these exact arguments; it says so here.
      const ap = msg?.approval;
      if (!ap || typeof ap !== 'object' || typeof ap.decisionId !== 'string' || !ap.decisionId) {
        throw new CommandError('refused: a changing browser command arrived without a verified Executive Guard approval');
      }
    }

    if (op === 'tabs') {
      const tabs = await api.queryTabs();
      const allowed = [];
      let hidden = 0;
      for (const t of tabs || []) {
        const host = hostOf(t.url);
        const entry = host ? allowEntryFor(settings, host) : null;
        if (!entry) { hidden += 1; continue; }
        allowed.push({ tabId: t.id, windowId: t.windowId, active: !!t.active, host, url: t.url, title: scrubCredentials(String(t.title || '').slice(0, 300)) });
      }
      return { ok: true, result: { tabs: allowed, hiddenTabs: hidden, allowedSites: Object.keys(settings.hosts).filter((h) => settings.hosts[h].enabled) } };
    }

    if (op === 'navigate') {
      const host = hostOf(args.url);
      const entry = allowEntryFor(settings, host);
      if (!entry) throw new CommandError(`${host} is not on Guard's browser-control allowlist`);
      if (!(await api.hasOrigins(originsForHost(entry)))) throw new CommandError(`Chrome has not granted Guard access to ${entry}; re-add it in the Guard popup`);
      if (args.tabId != null) {
        const tab = await api.getTab(args.tabId);
        const cur = hostOf(tab?.url);
        if (!cur || !allowEntryFor(settings, cur)) throw new CommandError('that tab is not on an allowed site');
        const t = await api.updateTab(args.tabId, { url: args.url });
        return { ok: true, result: { tabId: t?.id ?? args.tabId, navigatedTo: args.url } };
      }
      const t = await api.createTab({ url: args.url, active: true });
      return { ok: true, result: { tabId: t?.id, opened: args.url } };
    }

    // Everything else acts on one existing tab on an allowed site.
    const tab = await api.getTab(args.tabId).catch(() => null);
    if (!tab) throw new CommandError(`no tab ${args.tabId} (browser_tabs lists the tabs Guard may use)`);
    const host = hostOf(tab.url);
    const entry = host ? allowEntryFor(settings, host) : null;
    if (!entry) throw new CommandError('that tab is not on a site on Guard\'s browser-control allowlist');
    if (args.site != null && !sameSite(args.site, host)) {
      throw new CommandError(`refused: the tab is on ${host} now, not ${args.site}${mutating ? ' as approved; nothing was changed' : ''}`);
    }
    if (!(await api.hasOrigins(originsForHost(entry)))) throw new CommandError(`Chrome has not granted Guard access to ${entry}; re-add it in the Guard popup`);
    const base = { tabId: tab.id, host, url: tab.url };

    switch (op) {
      case 'read': {
        const r = await api.runInPage(tab.id, 'read', { mode: args.mode, selector: args.selector, maxChars: args.maxChars });
        return { ok: true, result: scrubDeep({ ...base, ...r }) };
      }
      case 'wait': {
        const r = await api.runInPage(tab.id, 'wait', { selector: args.selector, timeoutMs: args.timeoutMs });
        return { ok: true, result: { ...base, ...r } };
      }
      case 'screenshot': {
        if (!tab.active) throw new CommandError('that tab is not the visible tab in its window; Chrome can only picture the visible tab (browser_focus first, which needs an approval)');
        const dataUrl = await api.captureVisible(tab.windowId);
        return { ok: true, result: { ...base, format: 'jpeg', dataUrl } };
      }
      case 'focus': {
        await api.updateTab(tab.id, { active: true });
        if (tab.windowId != null) await api.focusWindow(tab.windowId).catch(() => {});
        return { ok: true, result: { ...base, focused: true } };
      }
      case 'click': {
        const r = await api.runInPage(tab.id, 'click', { selector: args.selector, label: args.label, postText: args.postText });
        if (!r?.ok) return { ok: false, error: r?.error || 'click failed', ...(r?.needsPostText ? { needsPostText: true } : {}) };
        return { ok: true, result: scrubDeep({ ...base, ...r }) };
      }
      case 'type': {
        const r = await api.runInPage(tab.id, 'type', { selector: args.selector, text: args.text, clear: args.clear === true, submit: args.submit === true });
        if (!r?.ok) return { ok: false, error: r?.error || 'type failed' };
        return { ok: true, result: scrubDeep({ ...base, ...r }) };
      }
      case 'fill_login':
        return { ok: false, ...(await fillLoginFromVault({ api, tab, host, entry, base, requestCredential })) };
      default:
        throw new CommandError(`unknown browser command ${op}`);
    }
  } catch (e) {
    return { ok: false, error: e?.message || String(e) };
  }
}

// ─── Vault sign-in (fill_login) ──────────────────────────────────────────────

/**
 * Look at the login form first (2FA/captcha -> stop, no form -> stop), and only
 * then ask the spoke for the credential, fill once, and forget it. The
 * returned object never carries the username or password.
 * Returns the fields to merge into { ok: false, ... } or a full { ok: true } result
 * (the caller spreads it after ok:false, so an ok:true here wins).
 */
async function fillLoginFromVault({ api, tab, host, entry, base, requestCredential }) {
  const stop = (reason, challenge) => ({ error: reason, ...(challenge ? { challenge, needsHuman: true } : {}) });
  const form = await api.runInPage(tab.id, 'loginForm', {});
  if (form?.challenge) return stop(`stopped: ${host} is showing a ${form.challenge === 'captcha' ? 'captcha' : '2-step verification code prompt'}. Guard never fills or submits those; Troy finishes this step by hand. Nothing was filled.`, form.challenge);
  if (!form?.hasPassword && !form?.hasUsername) return stop(`no sign-in form is visible on ${host}; open the site's sign-in page first. Nothing was filled.`);
  if (typeof requestCredential !== 'function') return stop('the Hands spoke cannot hand Guard a credential on this channel. Nothing was filled.');
  let cred = await requestCredential({ site: entry, host }).catch((e) => ({ ok: false, error: e?.message || String(e) }));
  if (!cred?.ok) return stop(`no credential from the vault for ${entry}: ${scrubCredentials(String(cred?.error || 'not available')).slice(0, 300)}. Nothing was filled.`);
  const payload = { username: typeof cred.username === 'string' ? cred.username : '', password: typeof cred.password === 'string' ? cred.password : '' };
  cred = null;
  let r;
  try {
    r = await api.runInPage(tab.id, 'fillLogin', payload);
  } finally {
    payload.username = '';
    payload.password = '';
  }
  if (!r?.ok) return stop(scrubCredentials(String(r?.error || 'fill failed')).slice(0, 300), r?.challenge || null);
  return {
    ok: true,
    result: {
      ...base,
      filled: Array.isArray(r.filled) ? r.filled.filter((f) => f === 'username' || f === 'password') : [],
      submitted: false,
      next: r.filled?.includes('password')
        ? 'Filled, not submitted. Clicking the sign-in button is a separate approval (browser_click). If a code or captcha appears, Troy finishes it by hand.'
        : 'Only the username step was on this page. Click Next (approval), then run browser_sign_in again for the password step.',
    },
  };
}

// ─── Native Messaging bridge (com.helmian.browser) ───────────────────────────

/**
 * Keeps one native port open to the browser host while browser control is on
 * and the nativeMessaging permission is granted. Commands arrive as
 * { type: 'helmian:browser-command', id, op, args, approval? } and are answered
 * with { type: 'helmian:browser-result', id, ok, result?, error? }.
 */
export function createBrowserControlBridge(storage, {
  hostName = BROWSER_NATIVE_HOST,
  messageTypes = null,
  connectNative = null,
  hasPermission = null,
  api = null,
  version = '0.0.0',
  minBackoffMs = 2000,
  maxBackoffMs = 60000,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
} = {}) {
  const types = { command: BROWSER_COMMAND_TYPE, result: BROWSER_RESULT_TYPE, hello: BROWSER_HELLO_TYPE, credentialRequest: BROWSER_CREDENTIAL_REQUEST_TYPE, credential: BROWSER_CREDENTIAL_TYPE, ...(messageTypes || {}) };
  let port = null;
  let state = 'disabled';
  let lastError = '';
  let backoffMs = minBackoffMs;
  let timer = null;
  let lastCommandAt = null;

  const opener = () => {
    if (typeof connectNative === 'function') return connectNative;
    const c = globalThis.chrome;
    return c?.runtime?.connectNative ? (name) => c.runtime.connectNative(name) : null;
  };
  const permitted = async () => {
    if (typeof hasPermission === 'function') return Boolean(await hasPermission());
    try { return Boolean(await chromeBrowserApi().hasPermission('nativeMessaging')); } catch { return false; }
  };

  function clearRetry() { if (timer) { clearTimer(timer); timer = null; } }

  function disconnect(next = 'disabled') {
    clearRetry();
    const cur = port;
    port = null;
    state = next;
    if (cur?.disconnect) { try { cur.disconnect(); } catch { /* already gone */ } }
  }

  // Credential replies from the spoke, by command id. One request per command.
  const credentialWaits = new Map();

  function requestCredentialOn(p, commandId) {
    return ({ site }) => new Promise((resolve) => {
      const id = String(commandId ?? '');
      if (!id || credentialWaits.has(id)) { resolve({ ok: false, error: 'one credential per command' }); return; }
      const t = setTimer(() => { credentialWaits.delete(id); resolve({ ok: false, error: 'the Hands spoke did not answer in time' }); }, CREDENTIAL_WAIT_MS);
      credentialWaits.set(id, (reply) => { clearTimer(t); credentialWaits.delete(id); resolve(reply); });
      try { p.postMessage({ type: types.credentialRequest, id, site }); } catch (e) { credentialWaits.get(id)?.({ ok: false, error: 'the browser channel closed' }); }
    });
  }

  function onCredential(msg) {
    const done = credentialWaits.get(String(msg?.id ?? ''));
    if (!done) return;
    done({ ok: msg.ok === true, username: msg.username, password: msg.password, error: msg.error });
  }

  async function onCommand(p, msg) {
    if (msg?.type === types.credential) { onCredential(msg); return; }
    if (!msg || msg.type !== types.command) return;
    lastCommandAt = new Date().toISOString();
    const deps = { ...(api ? { api } : {}), requestCredential: requestCredentialOn(p, msg.id) };
    const out = await handleBrowserCommand(storage, msg, deps);
    try { p.postMessage({ type: types.result, id: msg.id ?? null, ...out }); } catch { /* port closed mid-command */ }
  }

  async function sync() {
    const settings = await getBrowserSettings(storage);
    if (!settings.enabled) { lastError = ''; disconnect('disabled'); return status(); }
    if (!(await permitted())) { lastError = 'nativeMessaging permission not granted'; disconnect('permission-missing'); return status(); }
    if (port) { state = 'connected'; return status(); }
    const open = opener();
    if (!open) { state = 'disconnected'; lastError = 'connectNative unavailable'; return status(); }
    clearRetry();
    try {
      const p = open(hostName);
      p.onMessage.addListener((msg) => { void onCommand(p, msg); });
      p.onDisconnect.addListener(() => {
        const err = globalThis.chrome?.runtime?.lastError;
        if (port !== p) return;
        port = null;
        state = 'disconnected';
        lastError = err?.message || 'the Hands spoke closed the browser channel';
        const wait = backoffMs;
        backoffMs = Math.min(backoffMs * 2, maxBackoffMs);
        clearRetry();
        timer = setTimer(() => { timer = null; sync().catch(() => {}); }, wait);
      });
      port = p;
      state = 'connected';
      lastError = '';
      backoffMs = minBackoffMs;
      try { p.postMessage({ type: types.hello, version, protocol: 1 }); } catch { /* host gone; onDisconnect follows */ }
      return status();
    } catch (e) {
      port = null;
      state = 'disconnected';
      lastError = e?.message || String(e);
      return status();
    }
  }

  function status() {
    return { state, connected: state === 'connected' && Boolean(port), hostName, lastError, lastCommandAt };
  }

  return { sync, disconnect, status };
}
