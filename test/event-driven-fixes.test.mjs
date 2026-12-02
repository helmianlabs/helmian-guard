// Isolated verification tests for Guard event-driven fixes:
// 1. Accurate auth/scope error mapping in scribe-auth.js + scribe-client.js (no bad-name bricking)
// 2. Permission UI / Native Messaging reconnect manager in spoke-wake.js (fail closed, backoff, clean disable)
// 3. Recipient isolation, message-id dedupe, and idle zero model/tab calls.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { memoryStorage } from '../background/ledger.js';
import { inboxStatusViaMcp, SCRIBE_OAUTH_KEY } from '../background/scribe-auth.js';
import { getScribeSettings, inboxView, pollScribe, readScribeState, setScribeSettings } from '../background/scribe-client.js';
import {
  clearSitePause,
  DOM_FAIL_BACKOFF_MS,
  getPausedSites,
  isNudgeText,
  noteTab,
  nudgeText,
  pauseSite,
  recordNudge,
  setNudgeSettings,
} from '../background/nudge-policy.js';
import {
  WAKE_CAPABILITY,
  WAKE_ENVELOPE_AUDIENCE,
  createSpokeNativeBridgeManager,
  fetchRelaySigningKey,
  handleSpokeWakeEnvelope,
  setSpokeWakeSettings,
  wakeActionHashBrowser,
} from '../background/spoke-wake.js';
import { canonicalJson } from '../background/verify.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function makeKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' });
  const keyId = createHash('sha256').update(jwk.x).digest('hex').slice(0, 16);
  return { privateKey, pinned: { keyId, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x } } };
}

async function signWake(privateKey, keyId, overrides = {}) {
  const nowSec = Math.floor(Date.UTC(2026, 11, 1, 15, 0, 0) / 1000);
  const base = {
    aud: WAKE_ENVELOPE_AUDIENCE,
    envelopeId: 'wake_ed_001',
    correlationId: 'corr_ed_001',
    tenantId: 'tenant-acme',
    deviceId: 'dev-pc-1',
    seatId: 'claude.ai',
    provider: 'browser',
    messageId: 77,
    threadId: 77,
    iat: nowSec,
    exp: nowSec + 120,
    nonce: 'nonce-abcdef1234567890',
    capability: WAKE_CAPABILITY,
    ...overrides,
  };
  const actionHash = overrides.actionHash ?? await wakeActionHashBrowser(base);
  const payload = Buffer.from(canonicalJson({ ...base, actionHash }), 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(payload, 'utf8'), privateKey).toString('base64url');
  return { payload, signature, keyId };
}

function makeFakePort() {
  const msgListeners = [];
  const discListeners = [];
  let disconnected = false;
  const posted = [];
  return {
    posted,
    get disconnected() { return disconnected; },
    onMessage: { addListener(fn) { msgListeners.push(fn); } },
    onDisconnect: { addListener(fn) { discListeners.push(fn); } },
    postMessage(msg) { posted.push(msg); },
    disconnect() {
      disconnected = true;
      // Intentionally fire onDisconnect to ensure manager ignores trailing disconnect after disable!
      for (const fn of [...discListeners]) fn();
    },
    emitMessage(msg) { for (const fn of [...msgListeners]) fn(msg); },
    emitUnexpectedDisconnect() {
      disconnected = true;
      for (const fn of [...discListeners]) fn();
    },
  };
}

test('accurate auth errors: MCP scope error maps to 403 insufficient_scope and NEVER bricks mailbox as bad-name/Infinity', async () => {
  const mcpJson = (text) => async () => ({
    status: 200,
    headers: { get: () => 'application/json' },
    text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result: { isError: true, content: [{ type: 'text', text }] } }),
  });

  // 1. Scope denial from Door maps to 403 insufficient_scope (not 400 bad_request)
  const scopeRes = await inboxStatusViaMcp('https://scribe.example.test', 'tok', 'chatgpt', 0, {
    fetchImpl: mcpJson('This connection was not granted memory.write, which inbox_status needs.'),
  });
  assert.equal(scopeRes.status, 403);
  assert.equal(scopeRes.json.error, 'insufficient_scope');

  // 2. Actual bad mailbox name still maps to 400 bad_request
  const badNameRes = await inboxStatusViaMcp('https://scribe.example.test', 'tok', 'all', 0, {
    fetchImpl: mcpJson("'all' is reserved for broadcasts."),
  });
  assert.equal(badNameRes.status, 400);
  assert.equal(badNameRes.json.error, 'bad_request');

  // 3. Generic MCP tool failure maps to 500 mcp_tool_error (retryable, not bad-name)
  const genericRes = await inboxStatusViaMcp('https://scribe.example.test', 'tok', 'chatgpt', 0, {
    fetchImpl: mcpJson('temporary backend timeout'),
  });
  assert.equal(genericRes.status, 500);
  assert.equal(genericRes.json.error, 'mcp_tool_error');

  // 4. pollScribe records insufficient-scope accurately without setting bad-name or nextAt: Infinity
  const storage = memoryStorage();
  const now = Date.UTC(2026, 11, 1, 16, 0, 0);
  await storage.set(SCRIBE_OAUTH_KEY, {
    baseUrl: 'https://scribe.example.test',
    clientId: 'cid',
    tokenEndpoint: 'https://scribe.example.test/token',
    resource: 'https://scribe.example.test/mcp',
    accessToken: 'valid-access-token-1234',
    refreshToken: null,
    expiresAt: now + 3600_000,
    scope: 'memory.read',
  });
  await setScribeSettings(storage, {
    enabled: true,
    baseUrl: 'https://scribe.example.test',
    mailboxes: ['chatgpt'],
  });

  const pollRes = await pollScribe(storage, {
    now,
    fetchImpl: mcpJson('This connection was not granted memory.write, which inbox_status needs.'),
  });
  assert.equal(pollRes.skipped, 'token-rejected');

  const st = await readScribeState(storage);
  assert.equal(st.serverState, 'insufficient-scope');
  assert.equal(st.authError, 'insufficient_scope');
  assert.equal(st.boxes.chatgpt.state, 'insufficient-scope');
  assert.notEqual(st.boxes.chatgpt.state, 'bad-name');
  assert.notEqual(st.boxes.chatgpt.nextAt, Infinity);

  const view = await inboxView(storage);
  assert.equal(view.serverState, 'insufficient-scope');
  assert.equal(view.authError, 'insufficient_scope');
  assert.equal(view.mailboxes[0].state, 'insufficient-scope');
});

test('Spoke Native Messaging bridge manager: permission gating, backoff reconnect, clean disable, and relay key pinning', async () => {
  const storage = memoryStorage();
  let permissionGranted = false;
  const openedPorts = [];
  const timers = [];

  const mgr = createSpokeNativeBridgeManager(storage, {
    sendToTab: async () => ({ ok: true }),
    hasPermission: async () => permissionGranted,
    connectNative: () => {
      const p = makeFakePort();
      openedPorts.push(p);
      return p;
    },
    minBackoffMs: 1000,
    maxBackoffMs: 8000,
    setTimer: (fn, ms) => {
      const id = { fn, ms, cleared: false };
      timers.push(id);
      return id;
    },
    clearTimer: (id) => { if (id) id.cleared = true; },
  });

  // Disabled by default -> zero connectNative calls
  assert.equal((await mgr.sync()).state, 'disabled');
  assert.equal(openedPorts.length, 0);

  // Enabled without nativeMessaging permission -> fail closed (permission-missing)
  await setSpokeWakeSettings(storage, { enabled: true, tenantId: 't1', deviceId: 'pc-1' });
  const sMissing = await mgr.sync();
  assert.equal(sMissing.state, 'permission-missing');
  assert.equal(sMissing.connected, false);
  assert.equal(openedPorts.length, 0);

  // Grant permission -> connects cleanly
  permissionGranted = true;
  const sConn = await mgr.sync();
  assert.equal(sConn.state, 'connected');
  assert.equal(sConn.connected, true);
  assert.equal(openedPorts.length, 1);

  // Unexpected disconnect -> schedules exponential backoff reconnect (1000ms)
  openedPorts[0].emitUnexpectedDisconnect();
  assert.equal(mgr.status().state, 'disconnected');
  assert.equal(timers.length, 1);
  assert.equal(timers[0].ms, 1000);

  // Reconnect timer fires -> opens new port and resets backoff
  timers[0].fn();
  for (let i = 0; i < 20 && mgr.status().state !== 'connected'; i += 1) {
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.equal(mgr.status().state, 'connected');
  assert.equal(openedPorts.length, 2);

  // Intentional disable -> disconnects cleanly and MUST NOT schedule zombie reconnect timer
  await setSpokeWakeSettings(storage, { enabled: false });
  const sDis = await mgr.sync();
  assert.equal(sDis.state, 'disabled');
  assert.equal(sDis.connected, false);
  assert.equal(timers.length, 1, 'intentional disable must not schedule a reconnect timer');

  // Relay key pinning validates HTTPS and Ed25519 JWK
  const kp = makeKeypair();
  const pinned = await fetchRelaySigningKey('https://scribe.example.test', {
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ alg: 'Ed25519', ...kp.pinned }) }),
  });
  assert.equal(pinned.keyId, kp.pinned.keyId);
  assert.equal(pinned.publicKeyJwk.x, kp.pinned.publicKeyJwk.x);
  await assert.rejects(() => fetchRelaySigningKey('http://remote.example.test', { fetchImpl: async () => ({ ok: true }) }), /https:\/\//i);
});

test('Recipient isolation, message-id dedupe, and idle zero model/tab calls over Native Messaging bridge', async () => {
  const { privateKey, pinned } = makeKeypair();
  const storage = memoryStorage();
  const now = Date.UTC(2026, 11, 1, 15, 0, 30);

  await setNudgeSettings(storage, {
    enabled: true,
    sites: { 'chatgpt.com': true, 'claude.ai': true },
  });
  await setSpokeWakeSettings(storage, {
    enabled: true,
    tenantId: 'tenant-acme',
    deviceId: 'dev-pc-1',
    pinned,
  });
  await noteTab(storage, 10, 'chatgpt.com', now);
  await noteTab(storage, 20, 'claude.ai', now);

  const tabCalls = [];
  const fakePort = makeFakePort();
  const mgr = createSpokeNativeBridgeManager(storage, {
    hasPermission: async () => true,
    connectNative: () => fakePort,
    sendToTab: async (tabId, msg) => {
      tabCalls.push({ tabId, msg });
      return { ok: true, reason: 'sent' };
    },
  });

  await mgr.sync();
  assert.equal(mgr.status().connected, true);

  // 1. Idle period with connected bridge -> ZERO tab/model calls
  assert.equal(tabCalls.length, 0);

  // 2. Direct wake for claude.ai (message #77) -> ONLY tab 20 (claude.ai) woken; tab 10 (chatgpt) untouched!
  const env1 = await signWake(privateKey, pinned.keyId, { seatId: 'claude.ai', messageId: 77, envelopeId: 'w_iso_1', nonce: 'nonce-1111111111111111' });
  const r1 = await handleSpokeWakeEnvelope(storage, env1, {
    now,
    sendToTab: async (tabId, msg) => { tabCalls.push({ tabId, msg }); return { ok: true, reason: 'sent' }; },
  });
  assert.equal(r1.ok, true);
  assert.equal(tabCalls.length, 1);
  assert.equal(tabCalls[0].tabId, 20);
  assert.equal(tabCalls[0].msg.text, 'You have mail in Scribe.');

  // 3. Exact replay -> rejected, 0 extra tab calls
  const rReplay = await handleSpokeWakeEnvelope(storage, env1, {
    now: now + 1000,
    sendToTab: async (tabId, msg) => { tabCalls.push({ tabId, msg }); return { ok: true }; },
  });
  assert.equal(rReplay.ok, false);
  assert.equal(rReplay.reason, 'replay-rejected');
  assert.equal(tabCalls.length, 1);

  // 4. Freshly signed duplicate envelope (new nonce + envelopeId) for SAME (claude.ai, messageId 77) -> cursor deduped!
  const envDup = await signWake(privateKey, pinned.keyId, { seatId: 'claude.ai', messageId: 77, envelopeId: 'w_iso_2', nonce: 'nonce-2222222222222222' });
  const rDup = await handleSpokeWakeEnvelope(storage, envDup, {
    now: now + 2000,
    sendToTab: async (tabId, msg) => { tabCalls.push({ tabId, msg }); return { ok: true }; },
  });
  assert.equal(rDup.ok, false);
  assert.equal(rDup.reason, 'cursor-already-nudged');
  assert.equal(tabCalls.length, 1);

  // 5. Popup UI ships nativeMessaging request + status surface cleanly
  const popupHtml = await readFile(path.join(ROOT, 'popup', 'popup.html'), 'utf8');
  const popupJs = await readFile(path.join(ROOT, 'popup', 'popup.js'), 'utf8');
  assert.match(popupHtml, /id="spokeWakeEnabled"/);
  assert.match(popupHtml, /id="spokeWakeSave"/);
  assert.match(popupJs, /permissions\.request\(\{\s*permissions:\s*\['nativeMessaging'\]/);
  assert.match(popupJs, /'insufficient-scope'/);
});

test('OS-idle Catch-22: pollScribe never skips when user is away/idle', async () => {
  const storage = memoryStorage();
  const now = Date.UTC(2026, 11, 2, 10, 0, 0);
  await setScribeSettings(storage, {
    enabled: true,
    baseUrl: 'https://scribe.example.test',
    token: 'smk_test_token_1234567890',
    mailboxes: ['chatgpt'],
  });
  const res = await pollScribe(storage, {
    now,
    idle: true,
    fetchImpl: async () => ({
      status: 200,
      headers: { get: () => null },
      json: async () => ({
        generated_at: new Date(now).toISOString(),
        poll_after_seconds: 60,
        agent: 'chatgpt',
        unread_count: 1,
        newest_id: 99,
        cursor: 99,
        new: [{ id: 99, from: 'paul', subject: 'Wake up', priority: 'normal', created_at: new Date(now).toISOString() }],
      }),
    }),
  });
  assert.notEqual(res.skipped, 'idle');
  assert.equal(res.unread, 1);
  assert.equal(res.mail.length, 1);
  assert.equal(res.mail[0].items[0].id, 99);
});

test('Progressive pauseSite backoff (2m -> 10m -> 1h), clearSitePause, and popup resume UI', async () => {
  const storage = memoryStorage();
  const now = Date.UTC(2026, 11, 2, 10, 0, 0);

  const p1 = await pauseSite(storage, 'chatgpt.com', now);
  assert.equal(p1.count, 1);
  assert.equal(p1.waitMs, DOM_FAIL_BACKOFF_MS[0]);

  const p2 = await pauseSite(storage, 'chatgpt.com', now + 1000);
  assert.equal(p2.count, 2);
  assert.equal(p2.waitMs, DOM_FAIL_BACKOFF_MS[1]);

  const p3 = await pauseSite(storage, 'chatgpt.com', now + 2000);
  assert.equal(p3.count, 3);
  assert.equal(p3.waitMs, DOM_FAIL_BACKOFF_MS[2]);

  const active = await getPausedSites(storage, now + 3000);
  assert.ok(active['chatgpt.com']);
  assert.equal(active['chatgpt.com'].failures, 3);

  await clearSitePause(storage, 'chatgpt.com');
  const cleared = await getPausedSites(storage, now + 3000);
  assert.equal(Object.keys(cleared).length, 0);

  // recordNudge also clears any lingering pause/failure count
  await pauseSite(storage, 'claude.ai', now);
  await recordNudge(storage, { site: 'claude.ai', tabId: 5, mailbox: 'claude.ai', cursor: 10, now: now + 5000 });
  const afterSuccess = await getPausedSites(storage, now + 6000);
  assert.equal(Object.keys(afterSuccess).length, 0);

  const popupHtml = await readFile(path.join(ROOT, 'popup', 'popup.html'), 'utf8');
  const popupJs = await readFile(path.join(ROOT, 'popup', 'popup.js'), 'utf8');
  assert.match(popupHtml, /id="nudgePaused"/);
  assert.match(popupJs, /clearPause/);
});

test('content/nudge.js defines all 5 AI site adapters and InputEvent/value fallback', async () => {
  const src = await readFile(path.join(ROOT, 'content', 'nudge.js'), 'utf8');
  const fn = new Function('globalThis', `${src}\nreturn globalThis.HelmionNudge;`);
  const g = { __helmionNudgeNoAutoInstall: true };
  const api = fn(g);
  for (const site of ['chatgpt.com', 'claude.ai', 'gemini.google.com', 'grok.com', 'chat.mistral.ai']) {
    assert.ok(api.ADAPTERS[site], `missing adapter for ${site}`);
    assert.ok(api.ADAPTERS[site].composer.length > 0);
    assert.ok(api.ADAPTERS[site].send.length > 0);
  }
  assert.match(src, /if \(!done \|\| norm\(text\(composer\)\) !== norm\(value\)\)/);
});

test('minimal door-knock draft: nudgeText is strictly "You have mail in Scribe." and notify is false by default', async () => {
  assert.equal(nudgeText('claude.ai'), 'You have mail in Scribe.');
  assert.equal(nudgeText('chatgpt'), 'You have mail in Scribe.');
  assert.throws(() => nudgeText(''), /invalid mailbox name/);
  assert.throws(() => nudgeText('bad mailbox!'), /invalid mailbox name/);

  assert.equal(isNudgeText('You have mail in Scribe.'), true);
  assert.equal(isNudgeText('You have mail in Scribe. From Troy: hello'), false);
  assert.equal(isNudgeText('[Helmian Guard, automatic] You have unread Scribe mail.'), false);
  assert.equal(isNudgeText(''), false);

  const src = await readFile(path.join(ROOT, 'content', 'nudge.js'), 'utf8');
  const fn = new Function('globalThis', `${src}\nreturn globalThis.HelmionNudge;`);
  const api = fn({ __helmionNudgeNoAutoInstall: true });
  assert.equal(api.PREFIX, 'You have mail in Scribe.');

  const defaults = await getScribeSettings(memoryStorage());
  assert.equal(defaults.notify, false);
});
