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
  BROWSER_COMMAND_TYPE,
  BROWSER_HELLO_TYPE,
  BROWSER_RESULT_TYPE,
  allowEntryFor,
  createBrowserControlBridge,
  getBrowserSettings,
  handleBrowserCommand,
  normalizeHost,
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
  assert.deepEqual(s, { enabled: false, hosts: {} });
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

function socialPage({ composer = '' } = {}) {
  const pw = new El('input', { id: 'pw', type: 'password', value: 'hunter2-secret' });
  const otp = new El('input', { id: 'code', autocomplete: 'one-time-code', value: '123456' });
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
  const p = socialPage({ composer: 'Hello from Troy' });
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
