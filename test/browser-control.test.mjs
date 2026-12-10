// Guard browser control (Hands browser_* tools): settings, allowlist, the
// command handler's approval/site/allowlist gates, credential scrubbing, the
// native bridge, and the in-page script's refusals (passwords, mislabeled
// clicks, posts without the approved text).

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { memoryStorage } from '../background/ledger.js';
import {
  AI_SITE_PRESET,
  BROWSER_COMMAND_TYPE,
  BROWSER_CREDENTIAL_REQUEST_TYPE,
  BROWSER_CREDENTIAL_TYPE,
  BROWSER_HELLO_TYPE,
  BROWSER_RESULT_TYPE,
  SCRIBE_BROWSER_NATIVE_HOST,
  SCRIBE_BROWSER_MESSAGE_TYPES,
  allowEntryFor,
  createBrowserControlBridge,
  getBrowserSettings,
  handleBrowserCommand,
  normalizeHost,
  parseHostList,
  sameSite,
  scrubCredentials,
  setBrowserSettings,
  validateCommand,
} from '../background/browser-control.js';

const APPROVAL = { decisionId: 'dec_1', approvalId: 'appr_1' };

function fakeApi({ tabs = [], origins = true, page = {} } = {}) {
  const calls = [];
  return {
    calls,
    queryTabs: async () => tabs,
    getTab: async (id) => { const t = tabs.find((x) => x.id === id); if (!t) throw new Error('No tab with id'); return t; },
    updateTab: async (id, props) => { calls.push(['updateTab', id, props]); return { id }; },
    createTab: async (props) => { calls.push(['createTab', props]); return { id: 99 }; },
    focusWindow: async (w) => { calls.push(['focusWindow', w]); },
    captureVisible: async () => 'data:image/jpeg;base64,AAAA',
    hasOrigins: async () => origins,
    hasPermission: async () => true,
    runInPage: async (tabId, fn, arg) => { calls.push(['runInPage', tabId, fn, arg]); return typeof page[fn] === 'function' ? page[fn](arg) : page[fn]; },
  };
}

async function enabledStorage(hosts = ['x.com', 'example.com']) {
  const storage = memoryStorage();
  await setBrowserSettings(storage, { enabled: true });
  for (const h of hosts) await setBrowserSettings(storage, { addHost: h });
  return storage;
}

const TABS = [
  { id: 1, windowId: 10, active: true, url: 'https://example.com/', title: 'Example Domain' },
  { id: 2, windowId: 10, active: false, url: 'https://x.com/home', title: 'Home / X' },
  { id: 3, windowId: 10, active: false, url: 'https://mail.google.com/mail/u/0/', title: 'Inbox (3) - troy@' },
];

test('hosts normalize to bare DNS names; IPs, bare words and junk are refused', () => {
  assert.equal(normalizeHost('https://www.X.com/home?q=1'), 'www.x.com');
  assert.equal(normalizeHost('news.ycombinator.com'), 'news.ycombinator.com');
  assert.equal(normalizeHost('localhost'), null);
  assert.equal(normalizeHost('10.0.0.1'), null);
  assert.equal(normalizeHost(''), null);
  assert.equal(normalizeHost('not a host'), null);
});

test('browser control is off by default and every host is off until added', async () => {
  const storage = memoryStorage();
  const s = await getBrowserSettings(storage);
  assert.deepEqual(s, { enabled: false, vaultFill: false, hosts: {} });
  assert.equal(allowEntryFor(s, 'x.com'), null);
  const on = await setBrowserSettings(storage, { enabled: true });
  assert.equal(allowEntryFor(on, 'x.com'), null, 'turning it on allows no site by itself');
  const added = await setBrowserSettings(storage, { addHost: 'x.com' });
  assert.equal(allowEntryFor(added, 'x.com'), 'x.com');
  assert.equal(allowEntryFor(added, 'www.x.com'), 'x.com');
  assert.equal(allowEntryFor(added, 'evilx.com'), null, 'a lookalike suffix is not a subdomain');
  const off = await setBrowserSettings(storage, { toggleHost: { host: 'x.com', enabled: false } });
  assert.equal(allowEntryFor(off, 'x.com'), null);
  const disabled = await setBrowserSettings(storage, { enabled: false, toggleHost: { host: 'x.com', enabled: true } });
  assert.equal(allowEntryFor(disabled, 'x.com'), null, 'the master switch beats any host entry');
});

test('sameSite accepts the approved site and its subdomains, nothing else', () => {
  assert.equal(sameSite('x.com', 'x.com'), true);
  assert.equal(sameSite('x.com', 'www.x.com'), true);
  assert.equal(sameSite('www.reddit.com', 'reddit.com'), true);
  assert.equal(sameSite('x.com', 'linkedin.com'), false);
  assert.equal(sameSite('x.com', 'x.com.evil.net'), false);
});

test('commands are refused while browser control is off', async () => {
  const r = await handleBrowserCommand(memoryStorage(), { op: 'tabs' }, { api: fakeApi({ tabs: TABS }) });
  assert.equal(r.ok, false);
  assert.match(r.error, /Browser control is off/);
});

test('tabs lists only tabs on allowed sites and counts the rest without naming them', async () => {
  const storage = await enabledStorage();
  const r = await handleBrowserCommand(storage, { op: 'tabs' }, { api: fakeApi({ tabs: TABS }) });
  assert.equal(r.ok, true);
  assert.deepEqual(r.result.tabs.map((t) => t.tabId), [1, 2]);
  assert.equal(r.result.hiddenTabs, 1);
  assert.ok(!JSON.stringify(r.result).includes('mail.google.com'), 'a tab on a site not allowed is never described');
});

test('read runs without an approval, and scrubs credential shapes from what it returns', async () => {
  const storage = await enabledStorage();
  // Fake credential shapes, assembled at run time so secret scanners don't flag the fixture.
  const fakeKey = ['sk', 'abcdefghijklmnop1234'].join('-');
  const fakeGh = ['ghp', 'abcdefghijklmnopqrstuvwxyz123456'].join('_');
  const api = fakeApi({ tabs: TABS, page: { read: () => ({ title: 'Example Domain', text: `hello api_key=${fakeKey} and ${fakeGh} card 4111 1111 1111 1111` }) } });
  const r = await handleBrowserCommand(storage, { op: 'read', args: { tabId: 1, mode: 'text' } }, { api });
  assert.equal(r.ok, true);
  assert.equal(r.result.title, 'Example Domain');
  assert.ok(!r.result.text.includes(fakeKey) && !r.result.text.includes(fakeGh) && !/4111 1111/.test(r.result.text), r.result.text);
  assert.match(r.result.text, /\[REDACTED\]/);
});

test('reading a tab on a site that is not allowed is refused', async () => {
  const storage = await enabledStorage();
  const r = await handleBrowserCommand(storage, { op: 'read', args: { tabId: 3 } }, { api: fakeApi({ tabs: TABS }) });
  assert.equal(r.ok, false);
  assert.match(r.error, /allowlist/);
});

test('changing commands are refused without a verified approval from the spoke', async () => {
  const storage = await enabledStorage();
  for (const [op, args] of [
    ['click', { tabId: 2, site: 'x.com', selector: '#post', label: 'Post', postText: 'hi' }],
    ['type', { tabId: 2, site: 'x.com', selector: '#box', text: 'hi' }],
    ['focus', { tabId: 2, site: 'x.com' }],
    ['navigate', { url: 'https://x.com/compose' }],
  ]) {
    const api = fakeApi({ tabs: TABS, page: { click: { ok: true }, type: { ok: true } } });
    const r = await handleBrowserCommand(storage, { op, args }, { api });
    assert.equal(r.ok, false, op);
    assert.match(r.error, /without a verified Executive Guard approval/, op);
    assert.equal(api.calls.length, 0, `${op} touched the browser without an approval`);
  }
});

test('a changing command for one site is refused when the tab is on another site', async () => {
  const storage = await enabledStorage();
  const api = fakeApi({ tabs: TABS, page: { click: { ok: true } } });
  const r = await handleBrowserCommand(storage, { op: 'click', approval: APPROVAL, args: { tabId: 1, site: 'x.com', selector: '#a', label: 'More' } }, { api });
  assert.equal(r.ok, false);
  assert.match(r.error, /on example\.com now, not x\.com/);
  assert.equal(api.calls.length, 0);
});

test('an approved click and type reach the page with exactly the approved arguments', async () => {
  const storage = await enabledStorage();
  const api = fakeApi({ tabs: TABS, page: { click: (a) => ({ ok: true, clicked: { name: a.label } }), type: (a) => ({ ok: true, typed: a.text.length }) } });
  const c = await handleBrowserCommand(storage, { op: 'click', approval: APPROVAL, args: { tabId: 1, site: 'example.com', selector: 'a', label: 'More information' } }, { api });
  assert.equal(c.ok, true, c.error);
  const t = await handleBrowserCommand(storage, { op: 'type', approval: APPROVAL, args: { tabId: 2, site: 'x.com', selector: '[data-testid="tweetTextarea_0"]', text: 'hello' } }, { api });
  assert.equal(t.ok, true, t.error);
  assert.deepEqual(api.calls.map((x) => x.slice(0, 3)), [['runInPage', 1, 'click'], ['runInPage', 2, 'type']]);
  assert.deepEqual(api.calls[0][3], { selector: 'a', label: 'More information', postText: undefined });
});

test('navigate only goes to https sites on the allowlist', async () => {
  const storage = await enabledStorage();
  const api = fakeApi({ tabs: TABS });
  assert.match((await handleBrowserCommand(storage, { op: 'navigate', approval: APPROVAL, args: { url: 'http://x.com/' } }, { api })).error, /only https/);
  assert.match((await handleBrowserCommand(storage, { op: 'navigate', approval: APPROVAL, args: { url: 'https://evil.example.net/' } }, { api })).error, /not on Guard's browser-control allowlist/);
  const ok = await handleBrowserCommand(storage, { op: 'navigate', approval: APPROVAL, args: { url: 'https://example.com/a' } }, { api });
  assert.equal(ok.ok, true);
  assert.deepEqual(api.calls, [['createTab', { url: 'https://example.com/a', active: true }]]);
});

test('screenshot only pictures the visible tab', async () => {
  const storage = await enabledStorage();
  const api = fakeApi({ tabs: TABS });
  assert.equal((await handleBrowserCommand(storage, { op: 'screenshot', args: { tabId: 1 } }, { api })).result.format, 'jpeg');
  assert.match((await handleBrowserCommand(storage, { op: 'screenshot', args: { tabId: 2 } }, { api })).error, /not the visible tab/);
});

test('argument validation fails closed', () => {
  assert.throws(() => validateCommand('click', { tabId: 1, site: 'x.com', selector: '#a' }), /label is required/);
  assert.throws(() => validateCommand('type', { tabId: 1, site: 'x.com', selector: '#a', text: 'x'.repeat(5001) }), /longer than 5000/);
  assert.throws(() => validateCommand('read', { tabId: 1, mode: 'cookies' }), /mode must be/);
  assert.throws(() => validateCommand('eval', {}), /unknown browser command/);
});

test('scrubCredentials removes keys, tokens and card numbers but keeps ordinary text', () => {
  const s = scrubCredentials('Bearer abcdefghijklmnopqrstuvwxyz password: hunter22 hello world');
  assert.ok(!s.includes('abcdefghijklmnopqrstuvwxyz'));
  assert.ok(!s.includes('hunter22'));
  assert.match(s, /hello world/);
});

function fakePort() {
  const msgL = []; const discL = []; const posted = [];
  return {
    posted,
    onMessage: { addListener: (f) => msgL.push(f) },
    onDisconnect: { addListener: (f) => discL.push(f) },
    postMessage: (m) => posted.push(m),
    disconnect: () => {},
    emit: (m) => msgL.forEach((f) => f(m)),
    drop: () => discL.forEach((f) => f()),
  };
}

test('the bridge stays closed while off, connects to com.helmian.browser when on, and answers commands', async () => {
  const storage = memoryStorage();
  const opened = [];
  let port;
  const bridge = createBrowserControlBridge(storage, {
    connectNative: (name) => { opened.push(name); port = fakePort(); return port; },
    hasPermission: async () => true,
    api: fakeApi({ tabs: TABS }),
    version: '1.2.0',
    setTimer: () => 1, clearTimer: () => {},
  });
  assert.equal((await bridge.sync()).state, 'disabled');
  assert.deepEqual(opened, []);
  await setBrowserSettings(storage, { enabled: true, addHost: 'example.com' });
  const st = await bridge.sync();
  assert.equal(st.connected, true);
  assert.deepEqual(opened, ['com.helmian.browser']);
  assert.equal(port.posted[0].type, BROWSER_HELLO_TYPE);
  port.emit({ type: BROWSER_COMMAND_TYPE, id: 'c1', op: 'tabs' });
  await new Promise((r) => setTimeout(r, 10));
  const res = port.posted.find((m) => m.type === BROWSER_RESULT_TYPE);
  assert.equal(res.id, 'c1');
  assert.equal(res.ok, true);
  assert.deepEqual(res.result.tabs.map((t) => t.host), ['example.com']);
  port.emit({ type: 'helmian:spoke-wake', envelope: {} }); // AutoNudge traffic is not ours: ignored
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(port.posted.filter((m) => m.type === BROWSER_RESULT_TYPE).length, 1);
  port.drop();
  assert.equal(bridge.status().state, 'disconnected');
});

test('the bridge can connect to Scribe independently with its own native host and message namespace', async () => {
  const storage = await enabledStorage();
  const opened = [];
  let port;
  const bridge = createBrowserControlBridge(storage, {
    hostName: SCRIBE_BROWSER_NATIVE_HOST,
    messageTypes: SCRIBE_BROWSER_MESSAGE_TYPES,
    connectNative: (name) => { opened.push(name); port = fakePort(); return port; },
    hasPermission: async () => true,
    api: fakeApi({ tabs: TABS }),
    version: '1.3.2',
    setTimer: () => 1, clearTimer: () => {},
  });
  const status = await bridge.sync();
  assert.equal(status.connected, true);
  assert.deepEqual(opened, ['com.scribe.browser']);
  assert.equal(port.posted[0].type, 'scribe:browser-hello');
  port.emit({ type: 'scribe:browser-command', id: 's1', op: 'tabs' });
  await new Promise((r) => setTimeout(r, 10));
  const result = port.posted.find((m) => m.type === 'scribe:browser-result');
  assert.equal(result.id, 's1');
  assert.equal(result.ok, true, result.error);
  assert.deepEqual(result.result.tabs.map((t) => t.host), ['example.com', 'x.com']);
  port.emit({ type: 'helmian:browser-command', id: 'wrong', op: 'tabs' });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(port.posted.filter((m) => m.type === 'scribe:browser-result').length, 1,
    'Scribe channel ignores Helmian protocol messages');
  bridge.disconnect();
});

test('the bridge does not connect without the nativeMessaging permission', async () => {
  const storage = await enabledStorage();
  const bridge = createBrowserControlBridge(storage, { connectNative: () => { throw new Error('should not open'); }, hasPermission: async () => false });
  assert.equal((await bridge.sync()).state, 'permission-missing');
});

// ─── The in-page script, against a tiny fake DOM ────────────────────────────

class El {
  constructor(tagName, attrs = {}, children = [], text = '') {
    this.nodeType = 1;
    this.tagName = tagName.toUpperCase();
    this.attrs = { ...attrs };
    this.children = [];
    this.parentElement = null;
    this._text = text;
    this.value = attrs.value ?? '';
    this.clicked = 0;
    this.events = [];
    for (const c of children) this.append(c);
  }
  append(c) { c.parentElement = this; this.children.push(c); return c; }
  getAttribute(n) { return n in this.attrs ? String(this.attrs[n]) : null; }
  get id() { return this.attrs.id || ''; }
  get hidden() { return this.attrs.hidden === 'true' || this.attrs.hidden === ''; }
  get disabled() { return this.attrs.disabled === 'true'; }
  get readOnly() { return this.attrs.readonly === 'true'; }
  get type() { return this.attrs.type || ''; }
  get isContentEditable() { return this.attrs.contenteditable === 'true' || this.attrs.contenteditable === ''; }
  get innerText() { return [this._text, ...this.children.map((c) => (c.tagName === 'INPUT' || c.tagName === 'TEXTAREA') ? '' : c.innerText)].filter(Boolean).join(' '); }
  get textContent() { return this.innerText; }
  set textContent(v) { this._text = v; this.children = []; }
  get form() { let p = this.parentElement; while (p) { if (p.tagName === 'FORM') return p; p = p.parentElement; } return null; }
  getBoundingClientRect() { return { width: 10, height: 10 }; }
  scrollIntoView() {}
  focus() { doc.activeElement = this; }
  click() { this.clicked += 1; }
  dispatchEvent(e) { this.events.push(e.type); return true; }
  *walk() { for (const c of this.children) { yield c; yield* c.walk(); } }
}

function matchesSimple(el, sel) {
  const m = /^([a-z0-9]+)?(?:#([\w-]+))?((?:\[[^\]]+\])*)$/i.exec(sel.trim());
  if (!m) return false;
  if (m[1] && el.tagName.toLowerCase() !== m[1].toLowerCase()) return false;
  if (m[2] && el.attrs.id !== m[2]) return false;
  for (const a of (m[3].match(/\[[^\]]+\]/g) || [])) {
    const am = /^\[([\w-]+)(?:="([^"]*)")?\]$/.exec(a);
    if (!am) return false;
    if (!(am[1] in el.attrs)) return false;
    if (am[2] !== undefined && String(el.attrs[am[1]]) !== am[2]) return false;
  }
  return true;
}

let doc;
function makePage(body) {
  doc = {
    title: 'Test page',
    body,
    activeElement: null,
    querySelectorAll(selector) {
      const parts = selector.split(',').map((s) => s.trim()).filter((s) => !s.includes(':nth-of-type') && !s.includes(' '));
      return [...body.walk()].filter((el) => parts.some((p) => matchesSimple(el, p)));
    },
    getElementById(id) { return [...body.walk()].find((e) => e.attrs.id === id) || null; },
    execCommand(cmd, _ui, value) {
      const el = doc.activeElement;
      if (!el) return false;
      if (cmd === 'insertText') { if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') el.value += value; else el._text += value; return true; }
      if (cmd === 'delete' || cmd === 'selectAll') { if (cmd === 'delete') { el.value = ''; el._text = ''; } return true; }
      return false;
    },
  };
  return doc;
}

async function loadPageScript(document) {
  const src = await readFile(new URL('../content/browser-page.js', import.meta.url), 'utf8');
  const ctx = { document, location: { href: 'https://example.com/' }, Event: class { constructor(t) { this.type = t; } }, setTimeout, Date, Object, Array, String, Number, Promise, JSON, Math, URL };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(src, ctx);
  return ctx.__helmianBrowserPage;
}

function socialPage({ composer = '', withCode = true } = {}) {
  const pw = new El('input', { id: 'pw', type: 'password', value: 'hunter2-secret' });
  const otp = new El('input', { id: 'code', autocomplete: 'one-time-code', value: '123456' });
  if (!withCode) otp.attrs.hidden = 'true';
  const box = new El('div', { id: 'composer', contenteditable: 'true', role: 'textbox', 'aria-label': 'Post text' }, [], composer);
  const post = new El('button', { id: 'post', 'data-testid': 'tweetButton' }, [], 'Post');
  const more = new El('a', { id: 'more', href: '/more' }, [], 'More information');
  const search = new El('input', { id: 'q', type: 'search', value: 'dairyforge' });
  const body = new El('body', {}, [new El('h1', {}, [], 'Hello page'), pw, otp, box, post, more, search]);
  return { body, pw, otp, box, post, more, search };
}

test('page: password, one-time-code and payment fields are sensitive', async () => {
  const p = socialPage();
  const page = await loadPageScript(makePage(p.body));
  assert.equal(page.isSensitiveField(p.pw), true);
  assert.equal(page.isSensitiveField(p.otp), true);
  assert.equal(page.isSensitiveField(new El('input', { name: 'cardnumber' })), true);
  assert.equal(page.isSensitiveField(p.box), false);
});

test('page: read text and tree never carry a password or code value', async () => {
  const p = socialPage();
  const page = await loadPageScript(makePage(p.body));
  const t = page.read({ mode: 'text' });
  assert.match(t.text, /Hello page/);
  const tree = page.read({ mode: 'tree' });
  const json = JSON.stringify(tree);
  assert.ok(!json.includes('hunter2'), 'password value leaked into the tree');
  assert.ok(!json.includes('123456'), 'one-time code leaked into the tree');
  const pwItem = tree.elements.find((e) => e.selector === '#pw');
  assert.equal(pwItem.sensitive, true);
  assert.ok(tree.elements.find((e) => e.selector === '#post' && e.name === 'Post'));
});

test('page: a click whose label does not match the element is refused', async () => {
  const p = socialPage();
  const page = await loadPageScript(makePage(p.body));
  const r = page.click({ selector: '#more', label: 'Delete account' });
  assert.equal(r.ok, false);
  assert.match(r.error, /not "Delete account"/);
  assert.equal(p.more.clicked, 0);
});

test('page: a posting click needs postText, and it must be exactly what is written', async () => {
  // (No 2-step code prompt on screen: with one, a posting click stops; see the vault tests.)
  const p = socialPage({ composer: 'Hello from Troy', withCode: false });
  const page = await loadPageScript(makePage(p.body));
  const none = page.click({ selector: '#post', label: 'Post' });
  assert.equal(none.ok, false);
  assert.equal(none.needsPostText, true);
  const wrong = page.click({ selector: '#post', label: 'Post', postText: 'Something else' });
  assert.equal(wrong.ok, false);
  assert.match(wrong.error, /not the approved postText/);
  assert.equal(p.post.clicked, 0);
  const right = page.click({ selector: '#post', label: 'Post', postText: 'Hello  from Troy' });
  assert.equal(right.ok, true, right.error);
  assert.equal(right.submitted, true);
  assert.equal(p.post.clicked, 1, 'clicked exactly once');
});

test('page: a non-posting click with the right label goes through', async () => {
  const p = socialPage();
  const page = await loadPageScript(makePage(p.body));
  const r = page.click({ selector: '#more', label: 'more info' });
  assert.equal(r.ok, true, r.error);
  assert.equal(r.submitted, false);
  assert.equal(p.more.clicked, 1);
});

test('page: typing into a password or code field is refused; a composer takes the text', async () => {
  const p = socialPage();
  const page = await loadPageScript(makePage(p.body));
  assert.match(page.type({ selector: '#pw', text: 'x' }).error, /password, code or payment/);
  assert.match(page.type({ selector: '#code', text: '1' }).error, /password, code or payment/);
  assert.equal(p.pw.value, 'hunter2-secret');
  const r = page.type({ selector: '#composer', text: 'Draft words' });
  assert.equal(r.ok, true, r.error);
  assert.equal(p.box.innerText, 'Draft words');
});

test('page: wait resolves when the element is there and times out when it is not', async () => {
  const p = socialPage();
  const page = await loadPageScript(makePage(p.body));
  assert.equal((await page.wait({ selector: '#post', timeoutMs: 200 })).found, true);
  assert.equal((await page.wait({ selector: '#nope', timeoutMs: 200 })).found, false);
});

// ─── Bulk add and the AI-site preset ─────────────────────────────────────────

test('bulk: a comma or newline list is checked like a single add, deduplicated', () => {
  const r = parseHostList('x.com, https://www.LinkedIn.com/feed\nnews.ycombinator.com;x.com\n\n');
  assert.deepEqual(r.hosts, ['x.com', 'www.linkedin.com', 'news.ycombinator.com']);
  assert.deepEqual(r.invalid, []);
  const bad = parseHostList('x.com, localhost, 10.0.0.1, not_a_host');
  assert.deepEqual(bad.hosts, ['x.com']);
  assert.deepEqual(bad.invalid, ['localhost', '10.0.0.1', 'not_a_host']);
});

test('bulk: addHosts adds them all, or nothing when any entry is bad; single add still works; still off by default', async () => {
  const storage = memoryStorage();
  const s1 = await setBrowserSettings(storage, { addHosts: ['x.com', 'linkedin.com', 'youtube.com'] });
  assert.equal(s1.enabled, false, 'adding sites never turns browser control on');
  assert.deepEqual(Object.keys(s1.hosts).sort(), ['linkedin.com', 'x.com', 'youtube.com']);
  assert.equal(allowEntryFor(s1, 'x.com'), null, 'still off until the master switch');
  await assert.rejects(setBrowserSettings(storage, { addHosts: ['reddit.com', 'localhost'] }), /localhost.*nothing was added/);
  assert.equal((await getBrowserSettings(storage)).hosts['reddit.com'], undefined, 'no half-applied batch');
  await assert.rejects(setBrowserSettings(storage, { addHosts: [] }), /No sites/);
  const s2 = await setBrowserSettings(storage, { addHost: 'substack.com' });
  assert.ok(s2.hosts['substack.com']);
  const on = await setBrowserSettings(storage, { enabled: true });
  assert.equal(allowEntryFor(on, 'www.youtube.com'), 'youtube.com');
});

test('preset: the 5 AI sites, the same list in the popup and the worker', async () => {
  assert.deepEqual([...AI_SITE_PRESET], ['claude.ai', 'chatgpt.com', 'gemini.google.com', 'grok.com', 'chat.mistral.ai']);
  const popup = await readFile(new URL('../popup/browser-control-panel.js', import.meta.url), 'utf8');
  const m = /var AI_SITES = (\[[^\]]+\])/.exec(popup);
  assert.deepEqual(JSON.parse(m[1].replace(/'/g, '"')), [...AI_SITE_PRESET]);
  const html = await readFile(new URL('../popup/popup.html', import.meta.url), 'utf8');
  for (const id of ['bcHost', 'bcAdd', 'bcBulk', 'bcBulkAdd', 'bcPresetAI', 'bcVaultFill']) assert.match(html, new RegExp(`id="${id}"`), id);
  assert.match(html, />Add the 5 AI sites</);
  const s = await setBrowserSettings(memoryStorage(), { addHosts: [...AI_SITE_PRESET] });
  assert.deepEqual(Object.keys(s.hosts).sort(), [...AI_SITE_PRESET].sort());
});

// ─── Vault sign-in (fill_login) ──────────────────────────────────────────────

// Fake credentials only, built at run time so no secret scanner flags them.
const FAKE_USER = ['troy', 'example.test'].join('@');
const FAKE_PASS = ['fake', 'pass', 'for', 'tests', '42'].join('-');
const LOGIN_TABS = [{ id: 7, windowId: 1, active: true, url: 'https://x.com/i/flow/login', title: 'Log in to X' }];

async function vaultStorage({ vaultFill = true } = {}) {
  const storage = await enabledStorage(['x.com']);
  if (vaultFill) await setBrowserSettings(storage, { vaultFill: true });
  return storage;
}

function loginPage(form = { hasPassword: true, hasUsername: true, challenge: null }) {
  const filledWith = [];
  return { filledWith, page: { loginForm: () => form, fillLogin: (c) => { filledWith.push({ ...c }); return { ok: true, filled: ['username', 'password'], submitted: false }; } } };
}

function vaultCreds(calls, reply = { ok: true, username: FAKE_USER, password: FAKE_PASS }) {
  return async (req) => { calls.push(req); return reply; };
}

test('vault: the vault toggle is off by default and separate from browser control', async () => {
  const storage = await enabledStorage(['x.com']);
  assert.equal((await getBrowserSettings(storage)).vaultFill, false);
  const lp = loginPage();
  const asked = [];
  const r = await handleBrowserCommand(storage, { op: 'fill_login', args: { tabId: 7, site: 'x.com' }, approval: APPROVAL }, { api: fakeApi({ tabs: LOGIN_TABS, page: lp.page }), requestCredential: vaultCreds(asked) });
  assert.equal(r.ok, false);
  assert.match(r.error, /Vault sign-in is off/);
  assert.equal(asked.length, 0, 'no credential is even requested');
  const off = await setBrowserSettings(storage, { vaultFill: true, enabled: false });
  assert.equal(off.vaultFill, true);
  const r2 = await handleBrowserCommand(storage, { op: 'fill_login', args: { tabId: 7, site: 'x.com' }, approval: APPROVAL }, { api: fakeApi({ tabs: LOGIN_TABS, page: lp.page }), requestCredential: vaultCreds(asked) });
  assert.match(r2.error, /Browser control is off/, 'the master switch still wins');
  assert.equal(asked.length, 0);
});

test('vault: no Executive Guard approval, wrong site, or a site off the allowlist -> nothing requested, nothing filled', async () => {
  const storage = await vaultStorage();
  const asked = [];
  const lp = loginPage();
  const deps = { api: fakeApi({ tabs: [...LOGIN_TABS, { id: 8, windowId: 1, active: false, url: 'https://www.facebook.com/login', title: 'Facebook' }], page: lp.page }), requestCredential: vaultCreds(asked) };
  const noApproval = await handleBrowserCommand(storage, { op: 'fill_login', args: { tabId: 7, site: 'x.com' } }, deps);
  assert.match(noApproval.error, /without a verified Executive Guard approval/);
  const wrongSite = await handleBrowserCommand(storage, { op: 'fill_login', args: { tabId: 7, site: 'linkedin.com' }, approval: APPROVAL }, deps);
  assert.match(wrongSite.error, /not linkedin\.com as approved/);
  const offList = await handleBrowserCommand(storage, { op: 'fill_login', args: { tabId: 8, site: 'facebook.com' }, approval: APPROVAL }, deps);
  assert.match(offList.error, /not on a site on Guard's browser-control allowlist/);
  assert.equal(asked.length, 0);
  assert.equal(lp.filledWith.length, 0);
});

test('vault: an approved fill fetches the credential once, fills, never submits, and never returns it', async () => {
  const storage = await vaultStorage();
  const asked = [];
  const lp = loginPage();
  const api = fakeApi({ tabs: LOGIN_TABS, page: lp.page });
  const r = await handleBrowserCommand(storage, { op: 'fill_login', args: { tabId: 7, site: 'x.com' }, approval: APPROVAL }, { api, requestCredential: vaultCreds(asked) });
  assert.equal(r.ok, true, r.error);
  assert.deepEqual(asked, [{ site: 'x.com', host: 'x.com' }]);
  assert.deepEqual(lp.filledWith, [{ username: FAKE_USER, password: FAKE_PASS }]);
  assert.deepEqual(r.result.filled, ['username', 'password']);
  assert.equal(r.result.submitted, false);
  const out = JSON.stringify(r);
  assert.ok(!out.includes(FAKE_PASS) && !out.includes(FAKE_USER), 'the credential never comes back in the result');
  assert.deepEqual(api.calls.map((c) => c[2]), ['loginForm', 'fillLogin'], 'looked at the form first, then filled once');
  // The object handed to the page is wiped afterwards.
  const handed = api.calls.find((c) => c[2] === 'fillLogin')[3];
  assert.deepEqual(handed, { username: '', password: '' });
});

test('vault: a 2FA prompt or captcha stops before any credential is fetched', async () => {
  for (const challenge of ['2fa', 'captcha']) {
    const storage = await vaultStorage();
    const asked = [];
    const lp = loginPage({ hasPassword: false, hasUsername: false, challenge });
    const r = await handleBrowserCommand(storage, { op: 'fill_login', args: { tabId: 7, site: 'x.com' }, approval: APPROVAL }, { api: fakeApi({ tabs: LOGIN_TABS, page: lp.page }), requestCredential: vaultCreds(asked) });
    assert.equal(r.ok, false);
    assert.equal(r.challenge, challenge);
    assert.equal(r.needsHuman, true);
    assert.match(r.error, /Troy finishes this step by hand/);
    assert.equal(asked.length, 0, challenge);
  }
});

test('vault: no login form, or no vault entry, fills nothing', async () => {
  const storage = await vaultStorage();
  const asked = [];
  const none = loginPage({ hasPassword: false, hasUsername: false, challenge: null });
  const r1 = await handleBrowserCommand(storage, { op: 'fill_login', args: { tabId: 7, site: 'x.com' }, approval: APPROVAL }, { api: fakeApi({ tabs: LOGIN_TABS, page: none.page }), requestCredential: vaultCreds(asked) });
  assert.match(r1.error, /no sign-in form/);
  assert.equal(asked.length, 0);
  const lp = loginPage();
  const r2 = await handleBrowserCommand(storage, { op: 'fill_login', args: { tabId: 7, site: 'x.com' }, approval: APPROVAL }, { api: fakeApi({ tabs: LOGIN_TABS, page: lp.page }), requestCredential: vaultCreds(asked, { ok: false, error: 'no vault entry for x.com' }) });
  assert.equal(r2.ok, false);
  assert.match(r2.error, /no credential from the vault for x\.com: no vault entry/);
  assert.equal(lp.filledWith.length, 0);
});

test('vault bridge: the extension asks the spoke for the credential on the same port, once per command', async () => {
  const storage = await vaultStorage();
  let port;
  const lp = loginPage();
  const bridge = createBrowserControlBridge(storage, {
    connectNative: () => { port = fakePort(); return port; },
    hasPermission: async () => true,
    api: fakeApi({ tabs: LOGIN_TABS, page: lp.page }),
    setTimer: (f, ms) => setTimeout(f, Math.min(ms, 200)), clearTimer: (t) => clearTimeout(t),
  });
  await bridge.sync();
  port.emit({ type: BROWSER_COMMAND_TYPE, id: 'c9', op: 'fill_login', args: { tabId: 7, site: 'x.com' }, approval: APPROVAL });
  await new Promise((r) => setTimeout(r, 10));
  const ask = port.posted.find((m) => m.type === BROWSER_CREDENTIAL_REQUEST_TYPE);
  assert.deepEqual(ask, { type: BROWSER_CREDENTIAL_REQUEST_TYPE, id: 'c9', site: 'x.com' });
  port.emit({ type: BROWSER_CREDENTIAL_TYPE, id: 'nope', ok: true, username: 'x', password: 'y' }); // not this command: ignored
  port.emit({ type: BROWSER_CREDENTIAL_TYPE, id: 'c9', ok: true, username: FAKE_USER, password: FAKE_PASS });
  await new Promise((r) => setTimeout(r, 10));
  const res = port.posted.find((m) => m.type === BROWSER_RESULT_TYPE && m.id === 'c9');
  assert.equal(res.ok, true, res.error);
  assert.ok(!JSON.stringify(res).includes(FAKE_PASS));
  assert.deepEqual(lp.filledWith, [{ username: FAKE_USER, password: FAKE_PASS }]);
});

test('vault bridge: no answer from the spoke times out and fills nothing', async () => {
  const storage = await vaultStorage();
  let port;
  const lp = loginPage();
  const bridge = createBrowserControlBridge(storage, {
    connectNative: () => { port = fakePort(); return port; },
    hasPermission: async () => true,
    api: fakeApi({ tabs: LOGIN_TABS, page: lp.page }),
    setTimer: (f) => setTimeout(f, 20), clearTimer: (t) => clearTimeout(t),
  });
  await bridge.sync();
  port.emit({ type: BROWSER_COMMAND_TYPE, id: 'c10', op: 'fill_login', args: { tabId: 7, site: 'x.com' }, approval: APPROVAL });
  await new Promise((r) => setTimeout(r, 80));
  const res = port.posted.find((m) => m.type === BROWSER_RESULT_TYPE && m.id === 'c10');
  assert.equal(res.ok, false);
  assert.match(res.error, /did not answer in time/);
  assert.equal(lp.filledWith.length, 0);
});

function loginDom({ code = false, captcha = false, identifierOnly = false } = {}) {
  const user = new El('input', { id: 'user', type: 'text', name: 'username', autocomplete: 'username' });
  const pw = new El('input', { id: 'pw', type: 'password', name: 'password', autocomplete: 'current-password' });
  const signIn = new El('button', { id: 'go', type: 'submit' }, [], 'Log in');
  const kids = identifierOnly ? [user, signIn] : [user, pw, signIn];
  if (code) kids.push(new El('input', { id: 'otp', type: 'text', name: 'verification_code', autocomplete: 'one-time-code' }));
  const form = new El('form', { id: 'f' }, kids);
  const body = new El('body', {}, [new El('h1', {}, [], 'Sign in'), form, ...(captcha ? [new El('div', { id: 'cap', 'data-sitekey': 'site-key-placeholder' })] : [])]);
  return { body, user, pw, signIn };
}

test('page: fillLogin fills the login form only and never presses the button', async () => {
  const d = loginDom();
  const page = await loadPageScript(makePage(d.body));
  assert.deepEqual(JSON.parse(JSON.stringify(page.loginForm())), { hasPassword: true, hasUsername: true, challenge: null });
  const r = page.fillLogin({ username: FAKE_USER, password: FAKE_PASS });
  assert.equal(r.ok, true, r.error);
  assert.deepEqual([...r.filled], ['username', 'password']);
  assert.equal(r.submitted, false);
  assert.equal(d.user.value, FAKE_USER);
  assert.equal(d.pw.value, FAKE_PASS);
  assert.equal(d.signIn.clicked, 0, 'never submits');
  assert.ok(!JSON.stringify(r).includes(FAKE_PASS));
  assert.ok(d.pw.events.includes('input'), 'the page sees an input event');
});

test('page: identifier-first sign-in fills only the username step', async () => {
  const d = loginDom({ identifierOnly: true });
  const page = await loadPageScript(makePage(d.body));
  const r = page.fillLogin({ username: FAKE_USER, password: FAKE_PASS });
  assert.deepEqual([...r.filled], ['username']);
});

test('page: a 2-step code prompt or a captcha stops the fill and blocks a submit click', async () => {
  for (const opt of [{ code: true }, { captcha: true }]) {
    const d = loginDom(opt);
    const page = await loadPageScript(makePage(d.body));
    const want = opt.code ? '2fa' : 'captcha';
    assert.equal(page.loginForm().challenge, want);
    const r = page.fillLogin({ username: FAKE_USER, password: FAKE_PASS });
    assert.equal(r.ok, false);
    assert.equal(r.challenge, want);
    assert.equal(d.pw.value, '', 'nothing filled');
    const c = page.click({ selector: '#go', label: 'Log in', postText: 'anything' });
    assert.equal(c.ok, false);
    assert.match(c.error, /Troy finishes it by hand/);
    assert.equal(d.signIn.clicked, 0);
  }
});

test('page: typing into a password field is still refused outside the vault path', async () => {
  const d = loginDom();
  const page = await loadPageScript(makePage(d.body));
  const r = page.type({ selector: '#pw', text: 'abc' });
  assert.equal(r.ok, false);
  assert.match(r.error, /never types into those/);
});

test('validate: fill_login takes only a tab and the approved site (never a password)', () => {
  assert.deepEqual(validateCommand('fill_login', { tabId: 3, site: 'x.com', password: 'nope' }), { tabId: 3, site: 'x.com' });
  assert.throws(() => validateCommand('fill_login', { tabId: 3 }), /site is required/);
});

test('type: optional submit / pressEnter is off by default and passed to the page when true', async () => {
  const storage = await enabledStorage();
  const api = fakeApi({ tabs: TABS });
  const base = { tabId: 2, site: 'x.com', selector: '#box', text: 'hi' };
  assert.equal(validateCommand('type', base).submit, undefined);
  assert.equal(validateCommand('type', { ...base, pressEnter: true }).submit, true);
  assert.throws(() => validateCommand('type', { ...base, submit: 1 }), /submit must be a boolean/);
  await handleBrowserCommand(storage, { op: 'type', approval: APPROVAL, args: base }, { api });
  await handleBrowserCommand(storage, { op: 'type', approval: APPROVAL, args: { ...base, submit: true } }, { api });
  assert.equal(api.calls[0][3].submit, false);
  assert.equal(api.calls[1][3].submit, true);
});

test('navigate: an allowed host passes with a complex query string; a disallowed host is still refused', async () => {
  const storage = await enabledStorage(['x.com', 'example.com', 'linkedin.com']);
  const api = fakeApi({ tabs: TABS });
  const url = 'https://www.linkedin.com/search/results/people/?keywords=dairy%20logistics&origin=GLOBAL_SEARCH_HEADER';
  const ok = await handleBrowserCommand(storage, { op: 'navigate', approval: APPROVAL, args: { url } }, { api });
  assert.equal(ok.ok, true, ok.error);
  assert.equal(ok.result.opened, url);
  const bad = await handleBrowserCommand(storage, { op: 'navigate', approval: APPROVAL, args: { url: 'https://evil.example.net/search?keywords=dairy%20logistics&origin=X' } }, { api });
  assert.equal(bad.ok, false);
  assert.match(bad.error, /not on Guard's browser-control allowlist/);
});

test('page: submit after typing presses Enter and requestSubmit on the form; default does neither', async () => {
  const q = new El('input', { id: 'q', type: 'text' });
  const form = new El('form', { id: 'search' }, [q]);
  form.submitted = 0;
  form.requestSubmit = () => { form.submitted += 1; };
  const loose = new El('input', { id: 'loose', type: 'text' });
  const body = new El('body', {}, [form, loose]);
  const page = await loadPageScript(makePage(body));

  const plain = page.type({ selector: '#q', text: 'dairy logistics' });
  assert.equal(plain.ok, true, plain.error);
  assert.equal(plain.pressedEnter, undefined);
  assert.deepEqual(q.events.filter((e) => /key/.test(e)), []);
  assert.equal(form.submitted, 0);

  const sent = page.type({ selector: '#q', text: 'dairy logistics', submit: true });
  assert.equal(sent.ok, true, sent.error);
  assert.equal(sent.pressedEnter, true);
  assert.equal(sent.submitted, true);
  assert.deepEqual(q.events.filter((e) => /key/.test(e)), ['keydown', 'keypress', 'keyup']);
  assert.equal(form.submitted, 1);

  const noForm = page.type({ selector: '#loose', text: 'x', submit: true });
  assert.equal(noForm.ok, true, noForm.error);
  assert.equal(noForm.pressedEnter, true);
  assert.equal(noForm.submitted, false);
  assert.deepEqual(loose.events.filter((e) => /key/.test(e)), ['keydown', 'keypress', 'keyup']);
});
