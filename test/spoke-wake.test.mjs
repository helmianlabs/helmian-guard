// Commercial AutoNudge Guard Extension tests (signed wake verification,
// replay guard, capability isolation, quiet hours, browser-logged-out deferral).

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { memoryStorage } from '../background/ledger.js';
import { noteTab, setNudgeSettings } from '../background/nudge-policy.js';
import {
  WAKE_CAPABILITY,
  WAKE_ENVELOPE_AUDIENCE,
  handleSpokeWakeEnvelope,
  verifyWakeEnvelopeBrowser,
  wakeActionHashBrowser,
} from '../background/spoke-wake.js';
import { canonicalJson } from '../background/verify.js';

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
    envelopeId: 'wake_001',
    correlationId: 'corr_001',
    tenantId: 'tenant-acme',
    deviceId: 'dev-pc-1',
    seatId: 'chatgpt',
    provider: 'browser',
    messageId: 42,
    threadId: 42,
    iat: nowSec,
    exp: nowSec + 120,
    nonce: 'nonce-1234567890abcdef',
    capability: WAKE_CAPABILITY,
    ...overrides,
  };
  const actionHash = overrides.actionHash ?? await wakeActionHashBrowser(base);
  const payload = Buffer.from(canonicalJson({ ...base, actionHash }), 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(payload, 'utf8'), privateKey).toString('base64url');
  return { payload, signature, keyId };
}

test('Guard extension verifies valid signed wake envelope and wakes opted-in tab with fixed text only', async () => {
  const { privateKey, pinned } = makeKeypair();
  const storage = memoryStorage();
  const now = Date.UTC(2026, 11, 1, 15, 0, 30);

  await setNudgeSettings(storage, { enabled: true, sites: { 'chatgpt.com': true } });
  await noteTab(storage, 7, 'chatgpt.com', now);

  const env = await signWake(privateKey, pinned.keyId);
  const sent = [];
  const res = await handleSpokeWakeEnvelope(storage, env, {
    pinned,
    expectedTenantId: 'tenant-acme',
    expectedDeviceId: 'dev-pc-1',
    now,
    sendToTab: async (tabId, msg) => {
      sent.push({ tabId, msg });
      return { ok: true, reason: 'sent', messageRead: true };
    },
  });

  assert.equal(res.ok, true);
  assert.equal(res.outcome, 'sent');
  assert.equal(res.seatId, 'chatgpt');
  assert.equal(res.messageId, 42);
  assert.equal(res.correlationId, 'corr_001');
  assert.equal(res.messageRead, false, 'tab submit must never imply Scribe read state');
  assert.equal(res.replySent, false, 'tab submit must never imply Scribe reply state');
  assert.equal(sent.length, 1);
  assert.equal(sent[0].tabId, 7);
  assert.match(sent[0].msg.text, /^\[Helmian Guard, automatic\] You have unread Scribe mail/);

  // Replaying same envelope is rejected
  const replay = await handleSpokeWakeEnvelope(storage, env, {
    pinned,
    expectedTenantId: 'tenant-acme',
    expectedDeviceId: 'dev-pc-1',
    now: now + 1000,
    sendToTab: async () => ({ ok: true }),
  });
  assert.equal(replay.ok, false);
  assert.equal(replay.reason, 'replay-rejected');
});

test('Guard extension rejects forged envelope, forbidden fields, and capability escalation', async () => {
  const real = makeKeypair();
  const attacker = makeKeypair();
  const now = Date.UTC(2026, 11, 1, 15, 0, 30);

  const forged = await signWake(attacker.privateKey, real.pinned.keyId);
  assert.equal((await verifyWakeEnvelopeBrowser(forged, real.pinned, { now })).code, 'bad-signature');

  const withCmd = await signWake(real.privateKey, real.pinned.keyId, { command: 'rm -rf /' });
  assert.equal((await verifyWakeEnvelopeBrowser(withCmd, real.pinned, { now })).code, 'forbidden-fields');

  const escalated = await signWake(real.privateKey, real.pinned.keyId, { capability: 'act.write' });
  assert.equal((await verifyWakeEnvelopeBrowser(escalated, real.pinned, { now })).code, 'capability-escalation');

  // Context-engineering (#1987): reject preloaded history / tool catalog and oversized wake envelopes
  const withTools = await signWake(real.privateKey, real.pinned.keyId, { toolCatalog: ['run_powershell'] });
  assert.equal((await verifyWakeEnvelopeBrowser(withTools, real.pinned, { now })).code, 'forbidden-fields');

  const withHistory = await signWake(real.privateKey, real.pinned.keyId, { history: [{ body: 'full chat' }] });
  assert.equal((await verifyWakeEnvelopeBrowser(withHistory, real.pinned, { now })).code, 'forbidden-fields');

  const oversized = await signWake(real.privateKey, real.pinned.keyId, { blob: 'x'.repeat(2500) });
  assert.equal((await verifyWakeEnvelopeBrowser(oversized, real.pinned, { now })).code, 'envelope-too-large');
});

test('Guard extension honors off-by-default, quiet hours, and defers when browser is logged out', async () => {
  const { privateKey, pinned } = makeKeypair();
  const storage = memoryStorage();
  const now = Date.UTC(2026, 11, 1, 23, 30, 0);
  await noteTab(storage, 11, 'chatgpt.com', now);

  // Off by default
  const env1 = await signWake(privateKey, pinned.keyId, { envelopeId: 'w1', nonce: 'nonce-1111111111111111', iat: Math.floor(now / 1000), exp: Math.floor(now / 1000) + 120 });
  const rOff = await handleSpokeWakeEnvelope(storage, env1, { pinned, now, sendToTab: async () => ({ ok: true }) });
  assert.equal(rOff.ok, false);
  assert.equal(rOff.reason, 'master-off');

  // Quiet hours enabled (22..7 UTC; now is 23:30 UTC)
  await setNudgeSettings(storage, {
    enabled: true,
    sites: { 'chatgpt.com': true },
    quietHours: { enabled: true, startHour: 22, endHour: 7, tzOffsetMinutes: 0 },
  });
  const env2 = await signWake(privateKey, pinned.keyId, { envelopeId: 'w2', nonce: 'nonce-2222222222222222', iat: Math.floor(now / 1000), exp: Math.floor(now / 1000) + 120 });
  const rQuiet = await handleSpokeWakeEnvelope(storage, env2, { pinned, now, sendToTab: async () => ({ ok: true }) });
  assert.equal(rQuiet.ok, false);
  assert.equal(rQuiet.reason, 'quiet-hours');

  // Outside quiet hours, but browser logged out -> deferred (NOT ok / NOT acked)
  await setNudgeSettings(storage, { quietHours: { enabled: false } });
  const env3 = await signWake(privateKey, pinned.keyId, { envelopeId: 'w3', nonce: 'nonce-3333333333333333', iat: Math.floor(now / 1000), exp: Math.floor(now / 1000) + 120 });
  const rLoggedOut = await handleSpokeWakeEnvelope(storage, env3, {
    pinned,
    now,
    sendToTab: async () => ({ ok: false, reason: 'browser-logged-out', detail: 'site login screen detected' }),
  });
  assert.equal(rLoggedOut.ok, false);
  assert.equal(rLoggedOut.outcome, 'deferred');
  assert.equal(rLoggedOut.reason, 'browser-logged-out');
});

test('Troy ruling Dec 4: a wake carrying the letter subject and sender is accepted; the typed knock stays fixed', async () => {
  const { privateKey, pinned } = makeKeypair();
  const now = Date.UTC(2026, 11, 1, 15, 0, 30);
  const env = await signWake(privateKey, pinned.keyId, { subject: 'AutoNudge knock test 2026-12-04', from: 'paul' });
  const v = await verifyWakeEnvelopeBrowser(env, pinned, { now });
  assert.equal(v.ok, true, v.error);
  const long = await signWake(privateKey, pinned.keyId, { subject: 'x'.repeat(201) });
  assert.equal((await verifyWakeEnvelopeBrowser(long, pinned, { now })).code, 'invalid-subject');
  const body = await signWake(privateKey, pinned.keyId, { subject: 's', body: 'letter text' });
  assert.equal((await verifyWakeEnvelopeBrowser(body, pinned, { now })).code, 'forbidden-fields');

  const storage = memoryStorage();
  await setNudgeSettings(storage, { enabled: true, sites: { 'chatgpt.com': true } });
  await noteTab(storage, 7, 'chatgpt.com', now);
  const sent = [];
  await handleSpokeWakeEnvelope(storage, env, {
    pinned, now, expectedTenantId: 'tenant-acme', expectedDeviceId: 'dev-pc-1',
    sendToTab: async (tabId, msg) => { sent.push({ tabId, msg }); return { ok: true, reason: 'sent' }; },
  });
  assert.equal(sent.length, 1, 'the chatgpt tab is knocked once');
  assert.equal(sent[0].tabId, 7);
  for (const s of sent) assert.ok(!String(s.msg.text || '').includes('AutoNudge knock test'), 'subject never typed into the page');
});

test('Troy ruling Dec 4: Guard verifies the live relay hash that binds from and subject (letter 2429 shape)', async () => {
  const { createHash } = await import('node:crypto');
  const h = createHash('sha256').update(canonicalJson({ capability: 'wake.read', deviceId: 'pc-troy', from: 'paul', messageId: 2429, provider: 'browser', seatId: 'chatgpt', subject: 'AutoNudge knock test 2026-12-04', tenantId: 'troy', threadId: 2429 })).digest('hex');
  assert.equal(h.slice(0, 10), 'beba2c1dde');
  assert.equal(await wakeActionHashBrowser({ capability: 'wake.read', deviceId: 'pc-troy', from: 'paul', messageId: 2429, provider: 'browser', seatId: 'chatgpt', subject: 'AutoNudge knock test 2026-12-04', tenantId: 'troy', threadId: 2429 }), h);
  const { privateKey, pinned } = makeKeypair();
  const now = Date.UTC(2026, 11, 1, 15, 0, 30);
  const tampered = await signWake(privateKey, pinned.keyId, { from: 'paul', subject: 'a', actionHash: h });
  assert.equal((await verifyWakeEnvelopeBrowser(tampered, pinned, { now })).code, 'action-hash-mismatch');
  const badFrom = await signWake(privateKey, pinned.keyId, { from: 'Paul <x>' });
  assert.equal((await verifyWakeEnvelopeBrowser(badFrom, pinned, { now })).code, 'invalid-from');
});

test('A wake deferred for no live tab can be retried with the same envelope before exp, then is single-use', async () => {
  const { privateKey, pinned } = makeKeypair();
  const storage = memoryStorage();
  const now = Date.UTC(2026, 11, 1, 15, 0, 30);
  await setNudgeSettings(storage, { enabled: true, sites: { 'chatgpt.com': true } });
  const env = await signWake(privateKey, pinned.keyId, { envelopeId: 'wake_defer', nonce: 'nonce-defer-0000000001' });
  const opts = { pinned, expectedTenantId: 'tenant-acme', expectedDeviceId: 'dev-pc-1' };

  const first = await handleSpokeWakeEnvelope(storage, env, { ...opts, now, sendToTab: async () => ({ ok: true }) });
  assert.equal(first.outcome, 'deferred');
  assert.equal(first.reason, 'tab-unavailable');

  // The tab says hello; the Spoke retries the SAME envelope inside its 120 s window.
  await noteTab(storage, 9, 'chatgpt.com', now + 20000);
  const sent = [];
  const retry = await handleSpokeWakeEnvelope(storage, env, { ...opts, now: now + 20000, sendToTab: async (tabId, msg) => { sent.push(tabId); return { ok: true }; } });
  assert.equal(retry.ok, true);
  assert.equal(retry.outcome, 'sent');
  assert.deepEqual(sent, [9]);

  // Once delivered it stays single-use.
  const again = await handleSpokeWakeEnvelope(storage, env, { ...opts, now: now + 30000, sendToTab: async () => ({ ok: true }) });
  assert.equal(again.reason, 'replay-rejected');
});
