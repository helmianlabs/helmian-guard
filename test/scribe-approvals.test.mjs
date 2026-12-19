// Scribe Approvals: Always approve verdict + compact floating desktop card.

import test from 'node:test';
import assert from 'node:assert/strict';

const EXT_ID = 'fakeextid';
const store = new Map();
const alarmsCreated = new Map();
const messageListeners = [];
const sentMessages = [];
const windowsCreated = [];
const windowsUpdates = [];
const windowsOpen = new Map();
const windowRemovedListeners = [];
let nextWindowId = 200;

const CARD_URL = `chrome-extension://${EXT_ID}/popup/scribe-card.html`;

const chrome = {
  runtime: {
    id: EXT_ID,
    lastError: undefined,
    getURL: (p) => `chrome-extension://${EXT_ID}/${p}`,
    getManifest: () => ({ version: '1.4.0' }),
    onMessage: { addListener: (fn) => messageListeners.push(fn) },
    onStartup: { addListener: () => {} },
    onInstalled: { addListener: () => {} },
    sendMessage: (msg, cb) => { sentMessages.push(msg); if (cb) cb(); },
  },
  storage: {
    local: {
      async get(key) {
        if (key == null) return Object.fromEntries(store);
        return store.has(key) ? { [key]: store.get(key) } : {};
      },
      async set(obj) { for (const [k, v] of Object.entries(obj)) store.set(k, v); },
      async remove(key) { store.delete(key); },
    },
  },
  alarms: {
    create: (name, info) => alarmsCreated.set(name, info),
    clear: (name) => alarmsCreated.delete(name),
    onAlarm: { addListener: () => {} },
  },
  action: {
    setBadgeText: () => {},
    setBadgeBackgroundColor: () => {},
    setTitle: () => {},
  },
  permissions: {
    contains: (_p, cb) => cb(false),
  },
  notifications: {
    create: () => {},
    clear: () => {},
    onClicked: { addListener: () => {} },
  },
  windows: {
    create(opts, cb) {
      const id = nextWindowId++;
      const win = { id, type: opts.type, width: opts.width, height: opts.height, focused: opts.focused, tabs: [{ url: opts.url }] };
      windowsOpen.set(id, win);
      windowsCreated.push({ id, ...opts });
      if (cb) cb(win);
      return Promise.resolve(win);
    },
    get(id, cb) {
      const win = windowsOpen.get(id) || null;
      if (cb) cb(win);
      return Promise.resolve(win);
    },
    getAll(_opts, cb) {
      const list = Array.from(windowsOpen.values());
      if (cb) cb(list);
      return Promise.resolve(list);
    },
    update(id, info, cb) {
      const win = windowsOpen.get(id) || null;
      windowsUpdates.push({ id, ...info });
      if (cb) cb(win);
      return Promise.resolve(win);
    },
    onRemoved: {
      addListener: (fn) => windowRemovedListeners.push(fn),
    },
  },
};

globalThis.chrome = chrome;

const { parseApprovalsPage } = await import('../background/approvals-client.js');
const {
  decideScribeApproval,
  fetchScribeApprovalsView,
  scribeApprovalsView,
  getScribeApprovalsState,
} = await import('../background/scribe-approvals-client.js');
const worker = await import('../background/worker.js');

function fakeStorage() {
  const map = new Map();
  return {
    async get(k) { return map.get(k); },
    async set(k, v) { map.set(k, v); },
  };
}

function makeApprovalsHtml(items, flash = '') {
  const flashBlock = flash ? `<p class="flash">${flash}</p>` : '';
  if (!items.length) {
    return `<html><body>${flashBlock}<p class="empty">Nothing is waiting.</p></body></html>`;
  }
  const rows = items.map((a) => `
    <div class="req">
      <div class="sum">${a.summary}</div>
      <div class="meta">${a.meta || ''}</div>
      <form method="POST" action="/approvals/${encodeURIComponent(a.id)}/decide">
        <input type="hidden" name="csrf" value="${a.csrf || 'tok123'}" />
        <button type="submit" name="verdict" value="approve">Approve once</button>
        ${a.canAlwaysAllow ? '<button type="submit" name="verdict" value="always-allow" class="always">Always Allow this exact action</button>' : ''}
        <button type="submit" name="verdict" value="deny" class="deny">Deny</button>
      </form>
    </div>`).join('');
  return `<html><body>${flashBlock}${rows}</body></html>`;
}

function dispatchMessage(message, sender) {
  return new Promise((resolve) => {
    for (const fn of messageListeners) {
      fn(message, sender, resolve);
    }
  });
}

function resetWorld() {
  store.clear();
  sentMessages.length = 0;
  windowsCreated.length = 0;
  windowsUpdates.length = 0;
  windowsOpen.clear();
}

test('parseApprovalsPage detects canAlwaysAllow from Scribe HTML', () => {
  const html = makeApprovalsHtml([
    { id: 'req-1', summary: 'edit_file foo.js', canAlwaysAllow: true, csrf: 'c1' },
    { id: 'req-2', summary: 'other action', canAlwaysAllow: false, csrf: 'c2' },
  ]);
  const parsed = parseApprovalsPage(html);
  assert.equal(parsed.state, 'list');
  assert.equal(parsed.approvals.length, 2);
  assert.equal(parsed.approvals[0].canAlwaysAllow, true);
  assert.equal(parsed.approvals[1].canAlwaysAllow, false);
});

test('scribeApprovalsView exposes canAlwaysAllow and strips csrf', async () => {
  const storage = fakeStorage();
  const html = makeApprovalsHtml([
    { id: 'req-1', summary: 'write_file notes.txt', meta: 'Device: pc-troy', canAlwaysAllow: true, csrf: 'secret-csrf' },
  ]);
  const res = await fetchScribeApprovalsView(storage, {
    fetchImpl: async () => ({ status: 200, text: async () => html }),
  });
  assert.equal(res.ok, true);
  assert.equal(res.view.items.length, 1);
  assert.equal(res.view.items[0].canAlwaysAllow, true);
  assert.equal('csrf' in res.view.items[0], false);
});

test('decideScribeApproval sends verdict=always-allow with csrf to /approvals/:id/decide', async () => {
  const storage = fakeStorage();
  const listHtml = makeApprovalsHtml([
    { id: 'req-aa', summary: 'write_file notes.txt', canAlwaysAllow: true, csrf: 'csrf-aa' },
  ]);
  const afterHtml = makeApprovalsHtml([], 'Allowed permanently for this exact action on this device.');
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, method: init.method, body: init.body });
    if (init.method === 'GET') return { status: 200, text: async () => listHtml };
    return { status: 200, text: async () => afterHtml };
  };

  await fetchScribeApprovalsView(storage, { fetchImpl });
  const result = await decideScribeApproval(storage, 'req-aa', 'always-allow', { fetchImpl });

  assert.equal(result.ok, true);
  assert.match(result.flash, /Allowed permanently/i);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].url, 'https://scribe.dairyforge.com/approvals/req-aa/decide');
  assert.equal(calls[1].method, 'POST');
  const params = new URLSearchParams(calls[1].body);
  assert.equal(params.get('csrf'), 'csrf-aa');
  assert.equal(params.get('verdict'), 'always-allow');
});

test('floating Scribe card opens compact 380x340 popup on new approval and does not reopen after user closes it', async () => {
  resetWorld();
  const state1 = {
    session: 'in',
    count: 1,
    items: [{ id: 'a1', summary: 'write_file test.txt', meta: 'Device: pc-troy', canAlwaysAllow: true }],
  };

  const r1 = await worker.syncScribeApprovalCard(state1);
  assert.equal(r1.action, 'opened');
  assert.equal(windowsCreated.length, 1);
  assert.equal(windowsCreated[0].type, 'popup');
  assert.equal(windowsCreated[0].width, 380);
  assert.equal(windowsCreated[0].height, 340);
  assert.equal(windowsCreated[0].focused, true);
  assert.equal(windowsCreated[0].url, CARD_URL);

  // Same approval still pending: no duplicate window, no refocus spam
  const r2 = await worker.syncScribeApprovalCard(state1);
  assert.equal(r2.action, 'already-surfaced');
  assert.equal(windowsCreated.length, 1);

  // User closes the card without deciding
  const winId = r1.windowId;
  windowsOpen.delete(winId);
  for (const fn of windowRemovedListeners) fn(winId);
  await new Promise((r) => setTimeout(r, 10));

  // Next poll with the SAME pending approval ID does NOT reopen
  const r3 = await worker.syncScribeApprovalCard(state1);
  assert.equal(r3.action, 'already-surfaced');
  assert.equal(windowsCreated.length, 1);

  // A brand-new approval ID arrives -> opens a fresh card
  const state2 = {
    session: 'in',
    count: 2,
    items: [
      { id: 'a1', summary: 'write_file test.txt', canAlwaysAllow: true },
      { id: 'a2', summary: 'edit_file app.js', canAlwaysAllow: true },
    ],
  };
  const r4 = await worker.syncScribeApprovalCard(state2);
  assert.equal(r4.action, 'opened');
  assert.equal(windowsCreated.length, 2);

  // Another new approval ID arrives while card is ALREADY open -> focuses & refreshes instead of duplicating
  const state3 = {
    session: 'in',
    count: 3,
    items: [...state2.items, { id: 'a3', summary: 'copy_file a b', canAlwaysAllow: true }],
  };
  const r5 = await worker.syncScribeApprovalCard(state3);
  assert.equal(r5.action, 'focused');
  assert.equal(windowsCreated.length, 2);
  assert.ok(windowsUpdates.some((u) => u.id === r4.windowId && u.focused === true));
  assert.ok(sentMessages.some((m) => m && m.type === 'helmion:scribe-card-refresh'));

  // Count drops to 0 -> surfaced state clears so future approvals pop up again
  const r6 = await worker.syncScribeApprovalCard({ session: 'in', count: 0, items: [] });
  assert.equal(r6.action, 'none');
});

test('scribe-card.html sender is allowed scribe-approvals view/decide and refused other privileged messages', async () => {
  resetWorld();
  const cardSender = { id: EXT_ID, url: CARD_URL, tab: { id: 42 } };

  const refused = await dispatchMessage({ type: 'helmion:ledger-clear' }, cardSender);
  assert.equal(refused.ok, false);

  const refusedPc = await dispatchMessage({ type: 'helmion:pc-approvals-view' }, cardSender);
  assert.equal(refusedPc.ok, false);

  const allowedView = await dispatchMessage({ type: 'helmion:scribe-approvals-view', options: { force: false } }, cardSender);
  assert.equal(allowedView.ok, true);
  assert.equal(allowedView.view.session, 'out');
});
