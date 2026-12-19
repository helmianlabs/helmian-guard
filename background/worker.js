// The extension's background service worker.
//
// Coordinates local prompt/code scanning, claim detection, Executive Guard
// verification, unified approvals (PC Executive Guard + Scribe Door + Helmian
// Door), Scribe doorbell/AutoNudge, and dual-channel Browser Control
// (com.helmian.browser + com.scribe.browser).

import { scanBlocks } from './scan.js';
import {
  ALARM_PERIOD_MIN,
  MAILBOX_SITES,
  SCRIBE_ALARM,
  badgeFor,
  getScribeSettings,
  inboxView,
  isConfigured as scribeConfigured,
  noticeText,
  pollScribe,
  readScribeState,
  setScribeSettings,
  unreadByBox,
} from './scribe-client.js';
import { getAuth as getScribeAuth, signIn as scribeSignIn, signOut as scribeSignOut } from './scribe-auth.js';
import {
  APPROVALS_ALARM,
  approvalsView,
  badgeTextFor as approvalsBadgeText,
  decideApproval,
  getApprovalsState,
  pollApprovals,
  setApprovalsBadgeOwned,
  signInToApprovals,
} from './approvals-client.js';
import {
  SCRIBE_APPROVALS_ALARM,
  badgeTextFor as scribeApprovalsBadgeText,
  decideScribeApproval,
  getScribeApprovalsState,
  pollScribeApprovals,
  scribeApprovalsView,
  signInToScribeApprovals,
} from './scribe-approvals-client.js';
import {
  PC_APPROVALS_ALARM,
  badgeTextFor as pcBadgeText,
  decidePcApproval,
  getPcApprovalsState,
  pcApprovalsView,
  pollPcApprovals,
} from './pc-approvals-client.js';
import {
  clearSitePause, getNudgeSettings, getPausedSites, queuePending, readNudgeLog, runNudges, setNudgeSettings, noteTab, siteForHost,
} from './nudge-policy.js';
import {
  createSpokeNativeBridgeManager,
  fetchRelaySigningKey,
  getSpokeWakeSettings,
  handleSpokeWakeEnvelope,
  setSpokeWakeSettings,
} from './spoke-wake.js';
import { scanProse, scanProseProvenance } from './claims.js';
import {
  createBrowserControlBridge,
  SCRIBE_BROWSER_NATIVE_HOST,
  SCRIBE_BROWSER_MESSAGE_TYPES,
  getBrowserSettings,
  setBrowserSettings,
} from './browser-control.js';
import {
  getUploadSettings,
  setUploadSettings,
  uploadNewFindings,
} from './upload.js';
import {
  getExecutiveSettings,
  pairExecutive,
  pollApproval,
  requestDecision,
  setExecutiveSettings,
} from './executive.js';
import {
  getFlagsSettings,
  markAlertsSeen,
  pollAlerts,
  reportFlag,
  scanText,
  setFlagsSettings,
} from './flags-client.js';
import {
  KIND_UNVERIFIED_DECISION,
  appendEntry,
  chromeStorage,
  clearLedger,
  exportBundle,
  ledgerStats,
  makeEntry,
  readLedger,
} from './ledger.js';

// The one place the storage permission is used.
const ledger = chromeStorage();

// Approvals this browser session asked Executive Guard for: approvalId ->
// { nonce, actionHash }. Kept in memory on purpose; the content script asks
// again if the worker was evicted. Only approvals in here are ever polled.
const pendingApprovals = new Map();

function extensionVersion() {
  try { return chrome.runtime.getManifest().version; } catch { return '0.0.0'; }
}

// Sent with Flags reports as context.browser. Only the family, never the full UA.
function browserFamily() {
  const ua = String((typeof navigator !== 'undefined' && navigator.userAgent) || '');
  if (/Firefox\//.test(ua)) return 'firefox';
  if (/Edg\//.test(ua)) return 'edge';
  if (/Chrome\//.test(ua)) return 'chrome';
  return 'unknown';
}

// A message from one of this extension's own content scripts (in a tab).
function isFromOwnContentScript(sender) {
  if (!sender || !sender.tab || sender.id !== chrome.runtime.id) return false;
  try {
    return !String(sender.url || '').startsWith(chrome.runtime.getURL(''));
  } catch {
    return false;
  }
}

// What a content script may send for a decision. Raw page text never reaches
// the worker for this: the content script sends a redacted summary and a hash.
const DECIDE_KINDS = new Set(['prompt.send', 'prompt.paste', 'code.reveal']);
function cleanAction(input) {
  const a = input && typeof input === 'object' ? input : {};
  if (!DECIDE_KINDS.has(a.kind)) throw new Error(`unsupported action kind: ${String(a.kind)}`);
  if (!/^[0-9a-f]{64}$/.test(String(a.contentHash))) throw new Error('action needs a sha256 contentHash');
  return {
    kind: a.kind,
    site: String(a.site || 'unknown-site').toLowerCase().slice(0, 253),
    contentHash: String(a.contentHash),
    riskSignals: Array.isArray(a.riskSignals) ? a.riskSignals.map(String).slice(0, 32) : [],
    summary: String(a.summary || '').slice(0, 500),
  };
}

const RED = '#b3261e';
const AMBER = '#c77700';
const BLUE = '#4a5b7a';

let latestStatus = {
  protection: 'unknown',
  claims: 'unknown',
};

function setBadge(tabId, info) {
  if (typeof tabId !== 'number') return;
  try {
    if (info.broken) {
      chrome.action.setBadgeText({ tabId, text: '!' });
      chrome.action.setBadgeBackgroundColor({ tabId, color: AMBER });
      chrome.action.setTitle({ tabId, title: 'Helmion Guard needs attention — open for details' });
      return;
    }
    const dangerous = Number(info.dangerous) || 0;
    if (dangerous > 0) {
      chrome.action.setBadgeText({ tabId, text: String(dangerous) });
      chrome.action.setBadgeBackgroundColor({ tabId, color: RED });
      chrome.action.setTitle({
        tabId,
        title: `Helmion Guard flagged ${dangerous} destructive code block(s) on this page`,
      });
      return;
    }
    if (info.degraded) {
      chrome.action.setBadgeText({ tabId, text: '•' });
      chrome.action.setBadgeBackgroundColor({ tabId, color: BLUE });
      chrome.action.setTitle({ tabId, title: 'Helmion Guard is active — open for status' });
      return;
    }
    chrome.action.setBadgeText({ tabId, text: '' });
    chrome.action.setTitle({ tabId, title: 'Helmion Guard is watching this page' });
  } catch (error) {
    console.warn('[Helmion Guard] badge update failed:', error.message);
  }
}

const PRIVILEGED_TYPES = new Set([
  'helmion:ledger',
  'helmion:ledger-export',
  'helmion:ledger-clear',
  'helmion:guard-upload',
  'helmion:guard-upload-settings',
  'helmion:executive-settings',
  'helmion:executive-pair',
  'helmion:flags-settings',
  'helmion:flags-alerts',
  'helmion:scribe-settings',
  'helmion:scribe-inbox',
  'helmion:scribe-nudge',
  'helmion:scribe-signin',
  'helmion:nudge-settings',
  'helmion:spoke-wake-settings',
  'helmion:browser-control-settings',
  'helmion:approvals-view',
  'helmion:approvals-signin',
  'helmion:approvals-decide',
  'helmion:scribe-approvals-view',
  'helmion:scribe-approvals-signin',
  'helmion:scribe-approvals-decide',
  'helmion:pc-approvals-view',
  'helmion:pc-approvals-decide',
  'helmion:pc-approvals-open-window',
]);

function isFromOwnPopup(sender) {
  if (!sender || sender.tab) return false;
  if (sender.id !== chrome.runtime.id) return false;
  try {
    return String(sender.url || '').startsWith(chrome.runtime.getURL('popup/'));
  } catch {
    return false;
  }
}

const PC_WINDOW_TYPES = new Set([
  'helmion:pc-approvals-view',
  'helmion:pc-approvals-decide',
  'helmion:scribe-approvals-view',
  'helmion:scribe-approvals-signin',
  'helmion:scribe-approvals-decide',
]);

function isFromOwnApprovalsWindow(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  try {
    return String(sender.url || '').startsWith(chrome.runtime.getURL('popup/approvals-window.html'));
  } catch {
    return false;
  }
}

const SCRIBE_CARD_TYPES = new Set([
  'helmion:scribe-approvals-view',
  'helmion:scribe-approvals-decide',
]);

function isFromOwnScribeCard(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  try {
    return String(sender.url || '').startsWith(chrome.runtime.getURL('popup/scribe-card.html'));
  } catch {
    return false;
  }
}

// ─── SCRIBE DOOR-KNOCK ─────────────────────────────────────────────────────
const SCRIBE_BADGE = '#2e6b3a';
async function syncScribeAlarm() {
  try {
    const s = await getScribeSettings(ledger);
    if (!chrome.alarms) return;
    if (scribeConfigured(s)) chrome.alarms.create(SCRIBE_ALARM, { periodInMinutes: ALARM_PERIOD_MIN, delayInMinutes: 0.5 });
    else { chrome.alarms.clear(SCRIBE_ALARM); await refreshGlobalBadge(); }
  } catch (error) { console.warn('[Helmion Guard] scribe alarm sync failed:', error.message); }
}
async function notifyFresh(fresh) {
  if (!fresh || !fresh.length || !chrome.notifications) return;
  const granted = await new Promise((resolve) => {
    try { chrome.permissions.contains({ permissions: ['notifications'] }, (ok) => resolve(Boolean(ok))); } catch { resolve(false); }
  });
  if (!granted) return;
  for (const { mailbox, items } of fresh.slice(0, 4)) {
    const t = noticeText(mailbox, items);
    try {
      chrome.notifications.create(`helmion-scribe:${mailbox}:${items[items.length - 1].id}`, {
        type: 'basic', iconUrl: 'popup/icon-128.png', title: t.title, message: t.message, priority: 1,
      });
    } catch { /* notification is best effort */ }
  }
}
export async function runScribePoll(opts = {}) {
  const online = typeof navigator === 'undefined' || navigator.onLine !== false;
  const result = await pollScribe(ledger, { online, idle: false, ...opts });
  if (typeof result.unread === 'number') await refreshGlobalBadge();
  if (result.fresh) await notifyFresh(result.fresh);
  await runAutoNudge(result).catch((error) => console.warn('[Helmion Guard] auto-nudge pass failed:', error && error.message));
  return result;
}

// ─── HELMIAN DOOR APPROVALS POP-UP ─────────────────────────────────────────
const APPROVALS_BADGE = '#c77700';
async function syncApprovalsAlarm() {
  try {
    if (!chrome.alarms) return;
    const s = await getApprovalsState(ledger);
    if (s.session === 'in') chrome.alarms.create(APPROVALS_ALARM, { periodInMinutes: ALARM_PERIOD_MIN, delayInMinutes: 0.5 });
    else chrome.alarms.clear(APPROVALS_ALARM);
  } catch (error) { console.warn('[Helmion Guard] approvals alarm sync failed:', error.message); }
}

// ─── SCRIBE DOOR APPROVALS (1.4.0) ─────────────────────────────────────────
export const SCRIBE_KNOCK_ID = 'helmion-scribe-approvals';

export const SCRIBE_CARD_WINDOW_PAGE = 'popup/scribe-card.html';
export const SCRIBE_CARD_WINDOW_SIZE = Object.freeze({ width: 380, height: 340 });
export const SCRIBE_CARD_STATE_KEY = 'helmion.scribe-card.state';

async function getScribeCardState() {
  try {
    const raw = await ledger.get(SCRIBE_CARD_STATE_KEY);
    if (raw && typeof raw === 'object') {
      return {
        windowId: typeof raw.windowId === 'number' ? raw.windowId : null,
        surfacedIds: Array.isArray(raw.surfacedIds) ? raw.surfacedIds.map(String) : [],
      };
    }
  } catch { /* ignore */ }
  return { windowId: null, surfacedIds: [] };
}

async function saveScribeCardState(state) {
  try {
    await ledger.set(SCRIBE_CARD_STATE_KEY, {
      windowId: typeof state.windowId === 'number' ? state.windowId : null,
      surfacedIds: Array.isArray(state.surfacedIds) ? state.surfacedIds.map(String) : [],
    });
  } catch { /* ignore */ }
}

async function findOpenScribeCardWindowId(trackedId) {
  if (!chrome.windows) return null;
  if (typeof trackedId === 'number') {
    const win = await windowsCall('get', trackedId);
    if (win && typeof win.id === 'number') return win.id;
  }
  const url = chrome.runtime.getURL(SCRIBE_CARD_WINDOW_PAGE);
  const all = await windowsCall('getAll', { populate: true });
  const found = (all || []).find((w) => (w.tabs || []).some((t) => String(t.url || '') === url));
  return found && typeof found.id === 'number' ? found.id : null;
}

function notifyScribeCardRefresh() {
  try {
    if (chrome.runtime && typeof chrome.runtime.sendMessage === 'function') {
      const r = chrome.runtime.sendMessage({ type: 'helmion:scribe-card-refresh' }, () => { void chrome.runtime.lastError; });
      if (r && typeof r.catch === 'function') r.catch(() => {});
    }
  } catch { /* ignore */ }
}

export async function openScribeApprovalCard() {
  try {
    if (!chrome.windows || typeof chrome.windows.create !== 'function') return { opened: false, focused: false, windowId: null };
    const cardState = await getScribeCardState();
    const existingId = await findOpenScribeCardWindowId(cardState.windowId);
    if (existingId != null) {
      await windowsCall('update', existingId, { focused: true });
      await saveScribeCardState({ ...cardState, windowId: existingId });
      notifyScribeCardRefresh();
      return { opened: false, focused: true, windowId: existingId };
    }
    const url = chrome.runtime.getURL(SCRIBE_CARD_WINDOW_PAGE);
    const created = await windowsCall('create', {
      url,
      type: 'popup',
      width: SCRIBE_CARD_WINDOW_SIZE.width,
      height: SCRIBE_CARD_WINDOW_SIZE.height,
      focused: true,
    });
    const newId = created && typeof created.id === 'number' ? created.id : null;
    await saveScribeCardState({ ...cardState, windowId: newId });
    return { opened: Boolean(created), focused: false, windowId: newId };
  } catch {
    return { opened: false, focused: false, windowId: null };
  }
}

export async function syncScribeApprovalCard(state) {
  try {
    const items = state && state.session === 'in' && Array.isArray(state.items) ? state.items : [];
    const cardState = await getScribeCardState();
    if (items.length === 0) {
      if (cardState.surfacedIds.length > 0 || cardState.windowId != null) {
        await saveScribeCardState({ windowId: cardState.windowId, surfacedIds: [] });
      }
      return { action: 'none' };
    }
    const pendingIds = items.map((a) => String(a.id)).filter(Boolean);
    const surfacedSet = new Set(cardState.surfacedIds.filter((id) => pendingIds.includes(id)));
    const hasNew = pendingIds.some((id) => !surfacedSet.has(id));
    if (!hasNew) {
      if (surfacedSet.size !== cardState.surfacedIds.length) {
        await saveScribeCardState({ ...cardState, surfacedIds: Array.from(surfacedSet) });
      }
      return { action: 'already-surfaced' };
    }
    await saveScribeCardState({ ...cardState, surfacedIds: pendingIds });
    const res = await openScribeApprovalCard();
    return { action: res.focused ? 'focused' : (res.opened ? 'opened' : 'failed'), windowId: res.windowId };
  } catch {
    return { action: 'error' };
  }
}

async function syncScribeApprovalsAlarm() {
  try {
    if (!chrome.alarms) return;
    const s = await getScribeApprovalsState(ledger);
    if (s.session === 'in') chrome.alarms.create(SCRIBE_APPROVALS_ALARM, { periodInMinutes: 0.5, delayInMinutes: 0.25 });
    else chrome.alarms.clear(SCRIBE_APPROVALS_ALARM);
  } catch (error) { console.warn('[Helmion Guard] scribe approvals alarm sync failed:', error.message); }
}

export function scribeKnockText(state) {
  const first = (state && state.items && state.items[0]) || null;
  const ask = first && first.summary ? String(first.summary) : 'A Scribe action';
  const count = Number(state && state.count) || 0;
  return {
    title: 'Scribe Guard — an action is waiting for your decision',
    message: count > 1 ? `${ask} (${count} waiting in all.)` : ask,
  };
}

export async function notifyScribeKnock(before, after) {
  try {
    if (!chrome.notifications) return false;
    if (!before || !after) return false;
    if (Number(before.count) !== 0) return false;
    if (!(Number(after.count) > 0)) return false;
    if (after.session !== 'in') return false;
    if (!await notificationsGranted()) return false;
    const t = scribeKnockText(after);
    try {
      chrome.notifications.create(SCRIBE_KNOCK_ID, {
        type: 'basic', iconUrl: 'popup/icon-128.png', title: t.title, message: t.message, priority: 1,
      });
    } catch { return false; }
    return true;
  } catch { return false; }
}

export async function runScribeApprovalsPoll(opts = {}) {
  const before = await getScribeApprovalsState(ledger);
  const result = await pollScribeApprovals(ledger, opts);
  await refreshGlobalBadge();
  const after = await getScribeApprovalsState(ledger);
  await notifyScribeKnock(before, after);
  await syncScribeApprovalCard(after);
  if (result.session === 'out') await syncScribeApprovalsAlarm();
  return result;
}

// ─── THE GLOBAL BADGE: ONE ARBITER ─────────────────────────────────────────
const PC_BADGE = '#c77700';
async function refreshGlobalBadge() {
  try {
    const pc = await getPcApprovalsState(ledger);
    const pcCount = pc.session === 'in' ? (Number(pc.count) || 0) : 0;
    const scribeAppr = await getScribeApprovalsState(ledger);
    const scribeCount = scribeAppr.session === 'in' ? (Number(scribeAppr.count) || 0) : 0;
    const combinedCount = pcCount + scribeCount;
    if (combinedCount > 0) {
      const badgeText = pcCount > 0 ? pcBadgeText(combinedCount) : scribeApprovalsBadgeText(combinedCount);
      chrome.action.setBadgeText({ text: badgeText });
      chrome.action.setBadgeBackgroundColor({ color: PC_BADGE });
      const parts = [];
      if (pcCount > 0) parts.push(`${pcCount} PC approval(s)`);
      if (scribeCount > 0) parts.push(`${scribeCount} Scribe approval(s)`);
      chrome.action.setTitle({ title: `Helmian Guard: ${parts.join(' and ')} waiting for your decision` });
      await setApprovalsBadgeOwned(ledger, false);
      return;
    }
    const door = await getApprovalsState(ledger);
    const doorText = approvalsBadgeText(door.session === 'in' ? door.count : 0);
    if (doorText) {
      chrome.action.setBadgeText({ text: doorText });
      chrome.action.setBadgeBackgroundColor({ color: APPROVALS_BADGE });
      chrome.action.setTitle({ title: `Helmian Guard: ${door.count} approval(s) waiting for your decision` });
      await setApprovalsBadgeOwned(ledger, true);
      return;
    }
    if (door.badgeOwned) await setApprovalsBadgeOwned(ledger, false);
    const settings = await getScribeSettings(ledger);
    const inbox = settings.showBadge ? await inboxView(ledger) : null;
    const mailText = inbox ? badgeFor(inbox.unread) : '';
    chrome.action.setBadgeText({ text: mailText });
    if (mailText) {
      chrome.action.setBadgeBackgroundColor({ color: SCRIBE_BADGE });
      chrome.action.setTitle({ title: `Helmion Guard: ${inbox.unread} unread Scribe letter(s)` });
    }
  } catch { /* badge is best effort */ }
}

export async function runApprovalsPoll(opts = {}) {
  const result = await pollApprovals(ledger, opts);
  await refreshGlobalBadge();
  if (result.session === 'out') await syncApprovalsAlarm();
  return result;
}

// ─── PC APPROVALS ──────────────────────────────────────────────────────────
async function syncPcApprovalsAlarm() {
  try {
    if (!chrome.alarms) return;
    chrome.alarms.create(PC_APPROVALS_ALARM, { periodInMinutes: ALARM_PERIOD_MIN, delayInMinutes: 0.5 });
  } catch (error) { console.warn('[Helmion Guard] pc approvals alarm sync failed:', error.message); }
}
export async function runPcApprovalsPoll(opts = {}) {
  const before = await getPcApprovalsState(ledger);
  const result = await pollPcApprovals(ledger, opts);
  await refreshGlobalBadge();
  await notifyPcKnock(before, await getPcApprovalsState(ledger));
  return result;
}

export const PC_KNOCK_ID = 'helmion-pc-approvals';

export function pcKnockText(state) {
  const first = (state && state.items && state.items[0]) || null;
  const ask = first && first.summary ? String(first.summary) : 'An action';
  const count = Number(state && state.count) || 0;
  return {
    title: 'Helmian Guard — an action is waiting for your decision',
    message: count > 1 ? `${ask} (${count} waiting in all.)` : ask,
  };
}

async function notificationsGranted() {
  return new Promise((resolve) => {
    try {
      if (!chrome.permissions || typeof chrome.permissions.contains !== 'function') { resolve(false); return; }
      const r = chrome.permissions.contains({ permissions: ['notifications'] }, (ok) => { void chrome.runtime.lastError; resolve(Boolean(ok)); });
      if (r && typeof r.then === 'function') r.then((ok) => resolve(Boolean(ok)), () => resolve(false));
    } catch { resolve(false); }
  });
}

export async function notifyPcKnock(before, after) {
  try {
    if (!chrome.notifications) return false;
    if (!before || !after) return false;
    if (Number(before.count) !== 0) return false;
    if (!(Number(after.count) > 0)) return false;
    if (after.session !== 'in' || after.owner === false) return false;
    if (!await notificationsGranted()) return false;
    const t = pcKnockText(after);
    try {
      chrome.notifications.create(PC_KNOCK_ID, {
        type: 'basic', iconUrl: 'popup/icon-128.png', title: t.title, message: t.message, priority: 1,
      });
    } catch { return false; }
    return true;
  } catch { return false; }
}

// ─── UNIFIED APPROVALS WINDOW ──────────────────────────────────────────────
export const PC_APPROVALS_WINDOW_PAGE = 'popup/approvals-window.html';
export const PC_APPROVALS_WINDOW_SIZE = Object.freeze({ width: 420, height: 560 });
let pcApprovalsWindowId = null;

function windowsCall(method, ...args) {
  return new Promise((resolve) => {
    try {
      const r = chrome.windows[method](...args, (value) => { void chrome.runtime.lastError; resolve(value || null); });
      if (r && typeof r.then === 'function') r.then((value) => resolve(value || null), () => resolve(null));
    } catch { resolve(null); }
  });
}

async function focusPcApprovalsWindow(id) {
  const win = await windowsCall('get', id);
  if (!win) return false;
  await windowsCall('update', id, { focused: true });
  return true;
}

export async function openPcApprovalsWindow() {
  try {
    if (!chrome.windows || typeof chrome.windows.create !== 'function') return false;
    if (pcApprovalsWindowId != null) {
      if (await focusPcApprovalsWindow(pcApprovalsWindowId)) return true;
      pcApprovalsWindowId = null;
    }
    const url = chrome.runtime.getURL(PC_APPROVALS_WINDOW_PAGE);
    const all = await windowsCall('getAll', { populate: true });
    const found = (all || []).find((w) => (w.tabs || []).some((t) => String(t.url || '') === url));
    if (found && typeof found.id === 'number') {
      pcApprovalsWindowId = found.id;
      await focusPcApprovalsWindow(found.id);
      return true;
    }
    const created = await windowsCall('create', {
      url, type: 'popup', width: PC_APPROVALS_WINDOW_SIZE.width, height: PC_APPROVALS_WINDOW_SIZE.height,
    });
    if (created && typeof created.id === 'number') pcApprovalsWindowId = created.id;
    return Boolean(created);
  } catch { return false; }
}

if (chrome.windows && chrome.windows.onRemoved) {
  chrome.windows.onRemoved.addListener((windowId) => {
    if (windowId === pcApprovalsWindowId) pcApprovalsWindowId = null;
    getScribeCardState().then((s) => {
      if (s.windowId === windowId) saveScribeCardState({ ...s, windowId: null });
    }).catch(() => {});
  });
}

function openPcApprovalsSurface() {
  try { openPcApprovalsWindow(); } catch { /* best effort */ }
}

// ─── SCRIBE AUTO-NUDGE ─────────────────────────────────────────────────────
function sendToTab(tabId, message) {
  return new Promise((resolve) => {
    try {
      chrome.tabs.sendMessage(tabId, message, (answer) => { void chrome.runtime.lastError; resolve(answer || null); });
    } catch { resolve(null); }
  });
}
export async function runAutoNudge(result = {}, { now = Date.now() } = {}) {
  for (const { mailbox, items } of (result && result.mail) || []) await queuePending(ledger, mailbox, items, now);
  const unread = (result && result.boxes) || unreadByBox(await readScribeState(ledger));
  return runNudges(ledger, { sendToTab, now, unread });
}
function identityApi() {
  const b = globalThis.browser && globalThis.browser.identity;
  if (b && typeof b.launchWebAuthFlow === 'function') return { launch: (url) => b.launchWebAuthFlow({ url, interactive: true }), redirect: b.getRedirectURL() };
  const c = chrome.identity;
  if (c && typeof c.launchWebAuthFlow === 'function') {
    return {
      launch: (url) => new Promise((resolve, reject) => chrome.identity.launchWebAuthFlow({ url, interactive: true }, (final) => {
        const err = chrome.runtime.lastError; if (err || !final) reject(new Error((err && err.message) || 'Sign-in was cancelled')); else resolve(final);
      })),
      redirect: c.getRedirectURL(),
    };
  }
  return null;
}

function openMailboxSite(mailbox) {
  const url = MAILBOX_SITES[mailbox];
  if (!url) { try { if (chrome.action.openPopup) chrome.action.openPopup(); } catch { /* unsupported */ } return false; }
  try { chrome.tabs.create({ url }); return true; } catch { return false; }
}
if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === SCRIBE_ALARM) runScribePoll().catch(() => {});
    if (alarm && alarm.name === APPROVALS_ALARM) runApprovalsPoll().catch(() => {});
    if (alarm && alarm.name === SCRIBE_APPROVALS_ALARM) runScribeApprovalsPoll().catch(() => {});
    if (alarm && alarm.name === PC_APPROVALS_ALARM) runPcApprovalsPoll().catch(() => {});
  });
}
if (chrome.notifications && chrome.notifications.onClicked) {
  chrome.notifications.onClicked.addListener((id) => {
    if (id === PC_KNOCK_ID || id === SCRIBE_KNOCK_ID) {
      openPcApprovalsSurface();
      try { chrome.notifications.clear(id); } catch { /* ignore */ }
      return;
    }
    const m = /^helmion-scribe:([^:]+):/.exec(String(id));
    if (!m) return;
    openMailboxSite(m[1]);
    try { chrome.notifications.clear(id); } catch { /* ignore */ }
  });
}
const spokeBridge = createSpokeNativeBridgeManager(ledger, { sendToTab });
function syncSpokeBridge() {
  spokeBridge.sync().catch((error) => console.warn('[Helmion Guard] spoke native bridge sync failed:', error && error.message));
}
if (chrome.runtime.onStartup) chrome.runtime.onStartup.addListener(() => { syncScribeAlarm(); syncApprovalsAlarm(); syncScribeApprovalsAlarm(); syncPcApprovalsAlarm(); syncSpokeBridge(); });
if (chrome.runtime.onInstalled) chrome.runtime.onInstalled.addListener(() => { syncScribeAlarm(); syncApprovalsAlarm(); syncScribeApprovalsAlarm(); syncPcApprovalsAlarm(); syncSpokeBridge(); });
if (chrome.permissions && chrome.permissions.onAdded) chrome.permissions.onAdded.addListener(() => { syncSpokeBridge(); });
if (chrome.permissions && chrome.permissions.onRemoved) chrome.permissions.onRemoved.addListener(() => { syncSpokeBridge(); });
syncSpokeBridge();

// Browser control (Hands browser_* tools): dual-channel Helmian + Scribe.
const browserBridge = createBrowserControlBridge(ledger, { version: extensionVersion() });
const scribeBrowserBridge = createBrowserControlBridge(ledger, { hostName: SCRIBE_BROWSER_NATIVE_HOST, messageTypes: SCRIBE_BROWSER_MESSAGE_TYPES, version: extensionVersion() });
function syncBrowserBridge() {
  browserBridge.sync().catch((error) => console.warn('[Helmian Guard] Helmian browser bridge sync failed:', error && error.message));
  scribeBrowserBridge.sync().catch((error) => console.warn('[Helmian Guard] Scribe browser bridge sync failed:', error && error.message));
}
if (chrome.runtime.onStartup) chrome.runtime.onStartup.addListener(syncBrowserBridge);
if (chrome.runtime.onInstalled) chrome.runtime.onInstalled.addListener(syncBrowserBridge);
if (chrome.permissions && chrome.permissions.onAdded) chrome.permissions.onAdded.addListener(syncBrowserBridge);
if (chrome.permissions && chrome.permissions.onRemoved) chrome.permissions.onRemoved.addListener(syncBrowserBridge);
syncBrowserBridge();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  try {
    const type = message && message.type;

    if (PRIVILEGED_TYPES.has(type) && !isFromOwnPopup(sender)
      && !(PC_WINDOW_TYPES.has(type) && isFromOwnApprovalsWindow(sender))
      && !(SCRIBE_CARD_TYPES.has(type) && isFromOwnScribeCard(sender))) {
      console.warn('[Helmion Guard] refused a privileged ledger message from an unexpected sender:', type);
      sendResponse({ ok: false, error: 'this message is only accepted from the extension popup' });
      return false;
    }

    if (type === 'helmion:scan') {
      const results = scanBlocks(message.blocks || []);
      sendResponse({ ok: true, results });
      return false;
    }

    if (type === 'helmion:claims') {
      const results = scanProse(message.passages || []);
      sendResponse({ ok: true, results });
      return false;
    }

    if (type === 'helmion:provenance') {
      const results = scanProseProvenance(message.passages || []);
      sendResponse({ ok: true, results });
      return false;
    }

    if (type === 'helmion:log') {
      const entry = makeEntry(message.entry || {});
      appendEntry(ledger, entry)
        .then((result) => sendResponse({ ok: true, ...result }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:ledger') {
      readLedger(ledger)
        .then((entries) => sendResponse({ ok: true, entries }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:ledger-stats') {
      ledgerStats(ledger)
        .then((stats) => sendResponse({ ok: true, stats }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:ledger-export') {
      exportBundle(ledger)
        .then((bundle) => sendResponse({ ok: true, bundle }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:ledger-clear') {
      clearLedger(ledger)
        .then(() => sendResponse({ ok: true }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:guard-upload-settings') {
      const payload = message.settings || {};
      const isWrite = Object.prototype.hasOwnProperty.call(payload, 'enabled')
        || Object.prototype.hasOwnProperty.call(payload, 'deviceToken');
      const done = isWrite
        ? setUploadSettings(ledger, { enabled: payload.enabled, deviceToken: payload.deviceToken })
        : getUploadSettings(ledger);
      done
        .then((settings) => sendResponse({ ok: true, settings }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:guard-upload') {
      getUploadSettings(ledger)
        .then((settings) => {
          if (!settings.enabled) { sendResponse({ ok: true, skipped: 'not-enabled' }); return; }
          return uploadNewFindings(ledger).then((result) => sendResponse({ ok: true, ...result }));
        })
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    const fileUnverifiedDecision = async (result, site) => {
      const entry = makeEntry({
        kind: KIND_UNVERIFIED_DECISION,
        site: site || '',
        matched: result.ruleId,
        text: result.verifyError || result.reason || '',
        outcome: 'denied-unverified',
      });
      try { await appendEntry(ledger, entry); }
      catch (error) { console.warn('[Helmion Guard] could not file an unverified decision in the ledger:', error?.message || error); }
    };
    if (type === 'helmion:decide') {
      let action;
      try { action = cleanAction(message.action); }
      catch (error) { sendResponse({ ok: false, error: error.message }); return false; }
      requestDecision(ledger, action, { pendingApprovals })
        .then(async (decision) => {
          if (decision && decision.verified === false && decision.ruleId === 'unverified-decision') {
            await fileUnverifiedDecision(decision, action.site);
          }
          sendResponse({ ok: true, decision });
        })
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:approval-status') {
      pollApproval(ledger, String(message.approvalId || ''), { pendingApprovals })
        .then(async (status) => {
          if (status && status.verified === false && status.ruleId === 'unverified-decision') {
            await fileUnverifiedDecision(status, '');
          }
          sendResponse({ ok: true, status });
        })
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:executive-settings') {
      const payload = message.settings || {};
      const isWrite = ['enabled', 'serverUrl', 'deviceToken'].some((k) => Object.prototype.hasOwnProperty.call(payload, k));
      (isWrite ? setExecutiveSettings(ledger, payload) : getExecutiveSettings(ledger))
        .then((settings) => sendResponse({ ok: true, settings }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:executive-pair') {
      pairExecutive(ledger)
        .then((result) => sendResponse({ ok: true, ...result }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:flag') {
      const flag = message.flag || {};
      const entry = makeEntry({
        kind: 'ai-flag',
        site: flag.site,
        matched: `${flag.kind}: ${flag.rule}`,
        text: flag.excerpt,
        outcome: 'flagged',
      });
      appendEntry(ledger, entry)
        .then(() => reportFlag(ledger, {
          ...flag,
          id: flag.id || entry.id,
          url: (sender && (sender.url || (sender.tab && sender.tab.url))) || undefined,
        }, { version: extensionVersion(), browser: browserFamily() }))
        .then((report) => sendResponse({ ok: true, report }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:flags-config') {
      getFlagsSettings(ledger)
        .then((s) => sendResponse({ ok: true, scanBeforeSend: s.enabled && s.scanBeforeSend && s.hasKey && Boolean(s.baseUrl) && !s.keyRejected }))
        .catch(() => sendResponse({ ok: true, scanBeforeSend: false }));
      return true;
    }

    if (type === 'helmion:flags-scan') {
      if (!isFromOwnContentScript(sender)) { sendResponse({ ok: false, error: 'not allowed' }); return false; }
      scanText(ledger, typeof message.text === 'string' ? message.text : '')
        .then((result) => sendResponse({ ok: true, result }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:flags-alerts') {
      const opts = message.options || {};
      (opts.markSeen ? markAlertsSeen(ledger).then(() => pollAlerts(ledger, { force: false })) : pollAlerts(ledger, { force: opts.force === true }))
        .then((result) => sendResponse({ ok: true, ...result }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:flags-settings') {
      const payload = message.settings || {};
      const isWrite = ['enabled', 'baseUrl', 'apiKey', 'scanBeforeSend', 'dailyBudget'].some((k) => Object.prototype.hasOwnProperty.call(payload, k));
      (isWrite ? setFlagsSettings(ledger, payload) : getFlagsSettings(ledger))
        .then((settings) => sendResponse({ ok: true, settings }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:scribe-settings') {
      const payload = message.settings || {};
      const isWrite = ['enabled', 'baseUrl', 'token', 'mailboxes', 'includeLegacy', 'dailyBudget', 'notify', 'showBadge', 'unreadPath', 'clearToken'].some((k) => Object.prototype.hasOwnProperty.call(payload, k));
      (isWrite ? setScribeSettings(ledger, payload).then(async (r) => { await syncScribeAlarm(); return r; }) : getScribeSettings(ledger))
        .then(async (settings) => {
          const authError = await ledger.get('helmion.scribe.authError').catch(() => '');
          sendResponse({ ok: true, settings: { ...settings, authError: authError || '' } });
        })
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:scribe-inbox') {
      const force = message.options && message.options.force === true;
      (force ? runScribePoll({ force: true }) : Promise.resolve({}))
        .then(async (poll) => sendResponse({ ok: true, skipped: poll.skipped, ...(await inboxView(ledger)) }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:nudge-hello') {
      const site = sender && sender.tab && sender.tab.url ? siteForHost(new URL(sender.tab.url).hostname) : null;
      if (site && sender.tab.id != null) noteTab(ledger, sender.tab.id, site, Date.now()).catch(() => {});
      sendResponse({ ok: Boolean(site) });
      return false;
    }

    if (type === 'helmion:nudge-settings') {
      const payload = message.settings || {};
      const write = Object.keys(payload).length > 0;
      const run = async () => {
        if (message.clearPause) {
          await clearSitePause(ledger, message.clearPause === true ? null : String(message.clearPause));
        }
        const settings = write ? await setNudgeSettings(ledger, payload) : await getNudgeSettings(ledger);
        const [log, pausedSites] = await Promise.all([
          readNudgeLog(ledger),
          getPausedSites(ledger),
        ]);
        return { settings, log: log.slice(-20).reverse(), pausedSites };
      };
      run()
        .then(({ settings, log, pausedSites }) => sendResponse({ ok: true, settings, log, pausedSites }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:spoke-wake-settings') {
      const payload = message.settings || {};
      const write = Object.keys(payload).length > 0;
      const run = async () => {
        if (message.action === 'pin-relay-key') {
          const relayBase = String(message.relayUrl || '').trim() || (await getScribeSettings(ledger)).baseUrl;
          if (!relayBase) throw new Error('Enter a Scribe/Relay URL first');
          const pinned = await fetchRelaySigningKey(relayBase);
          const settings = await setSpokeWakeSettings(ledger, { ...payload, pinned });
          const bridge = await spokeBridge.sync();
          return { settings, bridge };
        }
        const settings = write ? await setSpokeWakeSettings(ledger, payload) : await getSpokeWakeSettings(ledger);
        const bridge = await spokeBridge.sync();
        return { settings, bridge };
      };
      run()
        .then(({ settings, bridge, scribeBridge }) => sendResponse({ ok: true, settings, bridge, scribeBridge }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:scribe-signin') {
      const action = message.action;
      const run = async () => {
        if (action === 'status') return getScribeAuth(ledger);
        if (action === 'signout') {
          await ledger.set('helmion.scribe.authError', '').catch(() => {});
          return scribeSignOut(ledger);
        }
        const s = await getScribeSettings(ledger);
        if (!s.baseUrl) throw new Error('Save the Scribe URL first');
        const id = identityApi();
        if (!id) throw new Error('This browser did not grant the identity permission needed for sign-in');
        const view = await scribeSignIn(ledger, s.baseUrl, { launch: id.launch, redirectUri: id.redirect });
        await ledger.set('helmion.scribe.authError', '').catch(() => {});
        await setScribeSettings(ledger, { clearRejected: true });
        await syncScribeAlarm();
        return view;
      };
      run()
        .then((auth) => sendResponse({ ok: true, auth }))
        .catch(async (error) => {
          const msg = error?.message || String(error);
          await ledger.set('helmion.scribe.authError', msg).catch(() => {});
          sendResponse({ ok: false, error: msg });
        });
      return true;
    }

    if (type === 'helmion:approvals-view') {
      const force = message.options && message.options.force === true;
      runApprovalsPoll({ force })
        .then(async () => sendResponse({ ok: true, view: approvalsView(await getApprovalsState(ledger)) }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:approvals-signin') {
      signInToApprovals(ledger, String(message.passphrase || ''))
        .then(async (result) => {
          await syncApprovalsAlarm();
          await refreshGlobalBadge();
          sendResponse(result);
        })
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:approvals-decide') {
      decideApproval(ledger, String(message.id || ''), message.verdict === 'approve' ? 'approve' : 'deny')
        .then(async (result) => {
          await refreshGlobalBadge();
          if (result.view && result.view.session === 'out') await syncApprovalsAlarm();
          sendResponse(result);
        })
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:scribe-approvals-view') {
      const force = message.options && message.options.force === true;
      runScribeApprovalsPoll({ force })
        .then(async () => sendResponse({ ok: true, view: scribeApprovalsView(await getScribeApprovalsState(ledger)) }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:scribe-approvals-signin') {
      signInToScribeApprovals(ledger, String(message.passphrase || ''))
        .then(async (result) => {
          await syncScribeApprovalsAlarm();
          await refreshGlobalBadge();
          await syncScribeApprovalCard(await getScribeApprovalsState(ledger));
          sendResponse(result);
        })
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:scribe-approvals-decide') {
      const verdict = message.verdict === 'always-allow'
        ? 'always-allow'
        : (message.verdict === 'approve' ? 'approve' : 'deny');
      decideScribeApproval(ledger, String(message.id || ''), verdict)
        .then(async (result) => {
          await refreshGlobalBadge();
          const latest = await getScribeApprovalsState(ledger);
          if (!latest.items || latest.items.length === 0) {
            await syncScribeApprovalCard(latest);
          }
          if (result.view && result.view.session === 'out') await syncScribeApprovalsAlarm();
          sendResponse(result);
        })
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:pc-approvals-view') {
      const force = message.options && message.options.force === true;
      runPcApprovalsPoll({ force })
        .then(async () => sendResponse({ ok: true, view: pcApprovalsView(await getPcApprovalsState(ledger)) }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:pc-approvals-decide') {
      decidePcApproval(ledger, String(message.id || ''), message.verdict === 'approve' ? 'approve' : 'deny')
        .then(async (result) => {
          await refreshGlobalBadge();
          sendResponse(result);
        })
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:pc-approvals-open-window') {
      openPcApprovalsWindow()
        .then((opened) => sendResponse(opened
          ? { ok: true, opened: true }
          : { ok: false, error: 'The approvals window could not be opened.' }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:browser-control-settings') {
      const patch = message.settings || {};
      const run = async () => {
        if (patch.pendingMode === 'denylist' || patch.pendingMode === null) {
          await ledger.set('pendingBrowserControlMode', patch.pendingMode || '');
        }
        if (Array.isArray(patch.pendingHosts) || patch.pendingHosts === null) {
          await ledger.set('pendingBrowserControlHosts', Array.isArray(patch.pendingHosts) ? patch.pendingHosts : []);
        }
        const { pendingMode: _pm, pendingHosts: _ph, ...cleanPatch } = patch;
        const settings = Object.keys(cleanPatch).length ? await setBrowserSettings(ledger, cleanPatch) : await getBrowserSettings(ledger);
        const bridge = await browserBridge.sync();
        const scribeBridge = await scribeBrowserBridge.sync();
        return { settings, bridge, scribeBridge };
      };
      run()
        .then(({ settings, bridge, scribeBridge }) => sendResponse({ ok: true, settings, bridge, scribeBridge }))
        .catch((error) => sendResponse({ ok: false, error: error?.message || String(error) }));
      return true;
    }

    if (type === 'helmion:scribe-nudge') {
      sendResponse({ ok: true, opened: openMailboxSite(String(message.mailbox || '')) });
      return false;
    }

    if (type === 'helmion:badge') {
      setBadge(sender && sender.tab ? sender.tab.id : undefined, message);
      sendResponse({ ok: true });
      return false;
    }

    if (type === 'helmion:status') {
      latestStatus = {
        protection: ['active', 'limited', 'needs-attention'].includes(message.protection)
          ? message.protection : 'unknown',
        claims: ['active', 'limited', 'unavailable'].includes(message.claims)
          ? message.claims : 'unknown',
      };
      sendResponse({ ok: true });
      return false;
    }

    if (type === 'helmion:guard-status') {
      sendResponse({ ok: true, status: latestStatus });
      return false;
    }

    sendResponse({ ok: false, error: `unknown message type: ${String(type)}` });
    return false;
  } catch (error) {
    sendResponse({ ok: false, error: error && error.message ? error.message : String(error) });
    return false;
  }
});

// Commit pending browser-control hosts or Deny-List mode when Chrome grants
// host permissions (since Chrome's permission prompt closes the popup).
clearSitePause(ledger).catch(() => {});
if (chrome.permissions?.onAdded?.addListener) {
  chrome.permissions.onAdded.addListener((perms) => {
    const origins = Array.isArray(perms?.origins) ? perms.origins : [];
    if (!origins.length) return;
    if (origins.includes('https://*/*')) {
      ledger.get('pendingBrowserControlMode').then((pm) => {
        if (pm !== 'denylist') return;
        return setBrowserSettings(ledger, { mode: 'denylist' })
          .then(() => ledger.set('pendingBrowserControlMode', ''));
      }).catch(() => {});
    }
    ledger.get('pendingBrowserControlHosts').then((data) => {
      const pending = Array.isArray(data) ? data : [];
      if (!pending.length) return;
      const granted = pending.filter((h) => origins.includes(`https://${h}/*`));
      if (!granted.length) return;
      return setBrowserSettings(ledger, { addHosts: granted })
        .then(() => {
          const remaining = pending.filter((h) => !granted.includes(h));
          return ledger.set('pendingBrowserControlHosts', remaining.length ? remaining : []);
        });
    }).catch(() => {});
  });
}
