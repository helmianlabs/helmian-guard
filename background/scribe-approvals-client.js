// Scribe approvals in the Guard popup and Approvals window (1.4.0).
//
// Dedicated client for Scribe's own approvals door (scribe.dairyforge.com).
// Kept completely separate from Helmian's door (approvals-client.js) and
// Helmian's PC proxy (pc-approvals-client.js): own storage key, own alarm,
// own cookie session.
//
// The passphrase is used for the single POST login call and never stored.
// Scribe's door sets an HttpOnly session cookie (scribe_appr) that the browser
// attaches via credentials:'include'. Reuses parseApprovalsPage from
// approvals-client.js because Scribe Door renders the exact same markup.

import { parseApprovalsPage } from './approvals-client.js';

export const SCRIBE_APPROVALS_STATE_KEY = 'helmion.scribe-approvals.state';
export const SCRIBE_APPROVALS_ALARM = 'helmion-scribe-approvals-poll';
export const DEFAULT_SCRIBE_DOOR_URL = 'https://scribe.dairyforge.com';
export const POLL_S = 15;
export const ERROR_BACKOFF_S = 300;
const TIMEOUT_MS = 8000;

function isAllowedUrl(value) {
  try {
    const url = new URL(String(value));
    if (url.username || url.password || url.search || url.hash) return false;
    if (url.protocol === 'https:') return true;
    return url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
  } catch {
    return false;
  }
}

function doorBase(state) {
  const stored = state && typeof state.doorUrl === 'string' ? state.doorUrl.replace(/\/+$/, '') : '';
  const raw = stored || DEFAULT_SCRIBE_DOOR_URL;
  return (isAllowedUrl(raw) ? raw : DEFAULT_SCRIBE_DOOR_URL).replace(/\/+$/, '');
}

async function req(fetchImpl, url, init = {}) {
  const doFetch = fetchImpl || ((...a) => fetch(...a));
  const ctl = typeof AbortController === 'function' ? new AbortController() : null;
  const t = ctl ? setTimeout(() => ctl.abort(), TIMEOUT_MS) : null;
  try {
    const res = await doFetch(url, { credentials: 'include', cache: 'no-store', ...init, ...(ctl ? { signal: ctl.signal } : {}) });
    const text = typeof res.text === 'function' ? await res.text() : '';
    return { status: res.status, text };
  } finally { if (t) clearTimeout(t); }
}

const DEFAULT_STATE = Object.freeze({
  doorUrl: DEFAULT_SCRIBE_DOOR_URL,
  session: 'out', // 'in' | 'out'
  items: [],
  count: 0,
  flash: '',
  lastError: '',
  stale: false,
  updatedAt: 0,
  nextAt: 0,
  errors: 0,
});

export async function getScribeApprovalsState(storage) {
  const value = await storage.get(SCRIBE_APPROVALS_STATE_KEY);
  const s = value && typeof value === 'object' ? value : {};
  return {
    ...DEFAULT_STATE,
    ...s,
    items: Array.isArray(s.items) ? s.items : [],
    count: Number.isFinite(s.count) ? s.count : (Array.isArray(s.items) ? s.items.length : 0),
  };
}

async function saveState(storage, state) {
  await storage.set(SCRIBE_APPROVALS_STATE_KEY, state);
  return state;
}

/** What the popup and Approvals window render. Items carry no csrf token. */
export function scribeApprovalsView(state) {
  return {
    doorUrl: doorBase(state),
    session: state.session,
    state: state.session === 'in' ? (state.lastError && state.stale ? 'unavailable' : 'list') : 'signed-out',
    items: state.items.map(({ id, summary, meta, canAlwaysAllow }) => ({ id, summary, meta, canAlwaysAllow: Boolean(canAlwaysAllow) })),
    count: state.count,
    flash: state.flash || '',
    lastError: state.lastError || '',
    stale: !!state.stale,
    updatedAt: state.updatedAt || 0,
  };
}

function applyPage(state, page, now) {
  if (page.state === 'list') {
    return {
      ...state, session: 'in', items: page.approvals, count: page.approvals.length,
      flash: page.flash || '', lastError: '', stale: false, updatedAt: now, errors: 0,
      nextAt: now + POLL_S * 1000,
    };
  }
  if (page.state === 'unavailable') {
    return {
      ...state, session: 'in', lastError: page.error || 'Scribe approvals are unavailable right now. Please try again.',
      stale: true, errors: state.errors + 1, nextAt: now + ERROR_BACKOFF_S * 1000,
    };
  }
  return {
    ...state, session: 'out', items: [], count: 0, flash: '',
    lastError: page.error || '', stale: false, updatedAt: now, errors: 0, nextAt: 0,
  };
}

export async function signInToScribeApprovals(storage, passphrase, { fetchImpl, now = Date.now(), doorUrl } = {}) {
  const before = await getScribeApprovalsState(storage);
  const base = doorBase(doorUrl ? { doorUrl } : before);
  let r;
  try {
    r = await req(fetchImpl, `${base}/approvals/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ passphrase: String(passphrase || '') }).toString(),
    });
  } catch {
    return { ok: false, error: 'Scribe approvals door could not be reached. Check your connection and try again.', view: scribeApprovalsView(before) };
  }
  const page = parseApprovalsPage(r.text);
  if (page.state === 'signed-out') {
    const next = await saveState(storage, { ...before, doorUrl: base, session: 'out', items: [], count: 0, lastError: page.error || '', nextAt: 0 });
    return { ok: false, error: page.error || 'Sign-in did not stick. Please try again.', view: scribeApprovalsView(next) };
  }
  const next = await saveState(storage, applyPage({ ...before, doorUrl: base }, page, now));
  return { ok: true, view: scribeApprovalsView(next) };
}

export async function fetchScribeApprovalsView(storage, { fetchImpl, now = Date.now(), doorUrl } = {}) {
  const before = await getScribeApprovalsState(storage);
  const base = doorBase(doorUrl ? { doorUrl } : before);
  let r;
  try {
    r = await req(fetchImpl, `${base}/approvals`, { method: 'GET' });
  } catch {
    const next = await saveState(storage, {
      ...before, lastError: 'Scribe approvals door could not be reached.', stale: before.session === 'in',
      errors: before.errors + 1, nextAt: now + ERROR_BACKOFF_S * 1000,
    });
    return { ok: false, error: next.lastError, view: scribeApprovalsView(next) };
  }
  const page = parseApprovalsPage(r.text);
  const next = await saveState(storage, applyPage({ ...before, doorUrl: base }, page, now));
  return { ok: page.state !== 'signed-out', view: scribeApprovalsView(next) };
}

export async function decideScribeApproval(storage, id, verdict, { fetchImpl, now = Date.now() } = {}) {
  const before = await getScribeApprovalsState(storage);
  if (before.session !== 'in') return { ok: false, error: 'Please sign in to Scribe approvals again.', view: scribeApprovalsView(before) };
  const item = before.items.find((a) => a.id === String(id));
  if (!item) {
    const refreshed = await fetchScribeApprovalsView(storage, { fetchImpl, now });
    return { ok: false, error: 'That Scribe request is no longer on the list.', view: refreshed.view };
  }
  const base = doorBase(before);
  let r;
  try {
    r = await req(fetchImpl, `${base}/approvals/${encodeURIComponent(item.id)}/decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf: item.csrf || '',
        verdict: verdict === 'always-allow' ? 'always-allow' : (verdict === 'approve' ? 'approve' : 'deny'),
      }).toString(),
    });
  } catch {
    return { ok: false, error: 'The decision could not be sent. The request is still waiting.', view: scribeApprovalsView(before) };
  }
  if (r.status === 401) {
    const next = await saveState(storage, {
      ...before, session: 'out', items: [], count: 0, lastError: 'Please sign in again.', nextAt: 0,
    });
    return { ok: false, error: 'Please sign in again.', view: scribeApprovalsView(next) };
  }
  if (r.status === 403) {
    const refreshed = await fetchScribeApprovalsView(storage, { fetchImpl, now });
    return { ok: false, error: 'That decision could not be sent. The list has been refreshed.', view: refreshed.view };
  }
  const page = parseApprovalsPage(r.text);
  const next = await saveState(storage, applyPage(before, page, now));
  if (page.state === 'signed-out') {
    return { ok: false, error: 'Please sign in again.', view: scribeApprovalsView(next) };
  }
  if (page.state === 'unavailable') {
    return { ok: false, error: page.error || 'Scribe approvals are unavailable right now. Please try again.', view: scribeApprovalsView(next) };
  }
  const decided = !next.items.some((a) => a.id === item.id);
  if (page.flash && /could not be decided/i.test(page.flash)) {
    return { ok: false, error: page.flash, view: scribeApprovalsView(next) };
  }
  if (!decided) {
    return { ok: false, error: 'That decision could not be confirmed. The request is still waiting.', view: scribeApprovalsView(next) };
  }
  return { ok: true, flash: page.flash || '', view: scribeApprovalsView(next) };
}

export async function pollScribeApprovals(storage, { fetchImpl, now = Date.now(), force = false } = {}) {
  const state = await getScribeApprovalsState(storage);
  if (!force && state.session !== 'in') return { skipped: 'signed-out', count: 0, session: 'out' };
  if (!force && state.nextAt && now < state.nextAt) return { skipped: 'not-due', count: state.count, session: state.session };
  const r = await fetchScribeApprovalsView(storage, { fetchImpl, now });
  const after = await getScribeApprovalsState(storage);
  return { ok: r.ok, count: after.count, session: after.session, view: r.view };
}

export function badgeTextFor(count) {
  const n = Number(count) || 0;
  return n <= 0 ? '' : n > 99 ? '99+' : String(n);
}
