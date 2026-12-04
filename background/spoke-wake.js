// Commercial AutoNudge Spoke <-> Guard Extension bridge (zero TCP listeners).
//
// Receives compact Ed25519-signed wake envelopes from the local Spoke over
// Chrome Native Messaging (which bridges to Spoke's ACL-hardened session
// Named Pipe / UDS — never localhost HTTP, never open ports).
//
// Fail-closed verification inside the extension:
//   - Ed25519 signature against pinned relay public key
//   - aud === 'helmian-autonudge-wake-v1'
//   - capability === 'wake.read' ONLY (wake can never grant act/write authority)
//   - zero forbidden fields (no prompt/body/command/secret)
//   - actionHash matches canonical fields
//   - exp/iat within bounds + durable replay nonce check
//   - tenant/device binding + Guard nudge-policy (off by default, kill switch,
//     per-site opt-in, quiet hours, cooldown, daily cap)
//
// Only the fixed Guard-authored wake text (nudgeText(mailbox)) is ever typed.

import { canonicalJson, sha256Hex } from './verify.js';
import {
  decideNudge,
  getNudgeSettings,
  liveTabs,
  logNudge,
  nudgeText,
  pauseSite,
  readNudgeState,
  recordNudge,
} from './nudge-policy.js';

export const WAKE_ENVELOPE_AUDIENCE = 'helmian-autonudge-wake-v1';
export const WAKE_CAPABILITY = 'wake.read';
export const SPOKE_NATIVE_HOST = 'com.helmian.spoke';
export const SPOKE_WAKE_SETTINGS_KEY = 'helmion.spoke.wake.settings';
export const SPOKE_WAKE_REPLAYS_KEY = 'helmion.spoke.wake.replays';
const MAX_WAKE_TTL_SECONDS = 300;
const CLOCK_SKEW_SECONDS = 30;
export const MAX_WAKE_ENVELOPE_BYTES = 2048;
// Troy's ruling (Dec 4 2026): the knock carries the letter number, subject and sender.
// The subject is a short plain string; Guard never types it into a page (the knock text stays fixed).
export const MAX_WAKE_SUBJECT_CHARS = 200;

const FORBIDDEN_FIELDS = new Set([
  'prompt', 'body', 'message', 'messages', 'history', 'transcript', 'context',
  'tools', 'toolcatalog', 'tool_catalog', 'catalog', 'systemprompt', 'system_prompt',
  'content', 'command', 'cmd',
  'shell', 'args', 'argv', 'script', 'code', 'secret', 'token',
  'apikey', 'api_key', 'password', 'authorization', 'env',
]);

function base64urlToBytes(text) {
  const b64 = String(text).replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export async function wakeActionHashBrowser(claims) {
  return sha256Hex(canonicalJson({
    capability: String(claims.capability),
    deviceId: String(claims.deviceId),
    messageId: Number(claims.messageId),
    provider: String(claims.provider),
    seatId: String(claims.seatId),
    tenantId: String(claims.tenantId),
    threadId: claims.threadId == null ? null : Number(claims.threadId),
    // Troy ruling Dec 4: when the knock carries the sender and subject, the relay binds them into the hash too.
    ...(claims.from != null ? { from: String(claims.from) } : {}),
    ...(claims.subject != null ? { subject: String(claims.subject) } : {}),
  }));
}

export async function verifyWakeEnvelopeBrowser(envelope, pinned, {
  expectedTenantId = null,
  expectedDeviceId = null,
  now = Date.now(),
} = {}) {
  try {
    if (!envelope || typeof envelope.payload !== 'string' || typeof envelope.signature !== 'string' || typeof envelope.keyId !== 'string') {
      return { ok: false, code: 'malformed-envelope', error: 'malformed wake envelope' };
    }
    if (envelope.payload.length > MAX_WAKE_ENVELOPE_BYTES * 2) {
      return { ok: false, code: 'envelope-too-large', error: `wake envelope exceeds ${MAX_WAKE_ENVELOPE_BYTES} byte cap` };
    }
    if (!pinned || !pinned.publicKeyJwk || !pinned.keyId) {
      return { ok: false, code: 'no-pinned-key', error: 'no pinned relay key' };
    }
    if (envelope.keyId !== pinned.keyId) {
      return { ok: false, code: 'key-id-mismatch', error: 'unpinned relay keyId' };
    }
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'OKP', crv: 'Ed25519', x: pinned.publicKeyJwk.x },
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    const sigOk = await crypto.subtle.verify(
      { name: 'Ed25519' },
      key,
      base64urlToBytes(envelope.signature),
      new TextEncoder().encode(envelope.payload),
    );
    if (!sigOk) return { ok: false, code: 'bad-signature', error: 'invalid Ed25519 signature' };

    const decodedBytes = base64urlToBytes(envelope.payload);
    if (decodedBytes.byteLength > MAX_WAKE_ENVELOPE_BYTES) {
      return { ok: false, code: 'envelope-too-large', error: `wake claims exceed ${MAX_WAKE_ENVELOPE_BYTES} byte cap` };
    }
    const claims = JSON.parse(new TextDecoder().decode(decodedBytes));
    if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
      return { ok: false, code: 'malformed-claims', error: 'claims must be an object' };
    }
    for (const k of Object.keys(claims)) {
      if (FORBIDDEN_FIELDS.has(k.toLowerCase())) {
        return { ok: false, code: 'forbidden-fields', error: `forbidden field in wake envelope: ${k}` };
      }
    }
    if (claims.subject != null && (typeof claims.subject !== 'string' || claims.subject.length > MAX_WAKE_SUBJECT_CHARS || /[\u0000-\u001f\u007f]/.test(claims.subject))) {
      return { ok: false, code: 'invalid-subject', error: `subject must be a plain string of at most ${MAX_WAKE_SUBJECT_CHARS} characters` };
    }
    if (claims.from != null && !/^[a-z0-9][a-z0-9._-]{0,39}$/.test(String(claims.from))) {
      return { ok: false, code: 'invalid-from', error: 'from must be a Scribe agent name' };
    }
    if (claims.aud !== WAKE_ENVELOPE_AUDIENCE) return { ok: false, code: 'wrong-audience', error: 'wrong wake audience' };
    if (claims.capability !== WAKE_CAPABILITY) return { ok: false, code: 'capability-escalation', error: 'wake capability must be wake.read' };
    if (claims.provider !== 'browser') return { ok: false, code: 'wrong-provider', error: 'extension only handles browser wakes' };
    if (typeof claims.iat !== 'number' || typeof claims.exp !== 'number') return { ok: false, code: 'invalid-timestamps', error: 'invalid timestamps' };
    const nowSec = now / 1000;
    if (claims.exp <= claims.iat || (claims.exp - claims.iat) > MAX_WAKE_TTL_SECONDS) return { ok: false, code: 'invalid-ttl', error: 'invalid wake TTL' };
    if (claims.iat > nowSec + CLOCK_SKEW_SECONDS) return { ok: false, code: 'future-iat', error: 'wake issued in future' };
    if (claims.exp <= nowSec) return { ok: false, code: 'expired', error: 'wake envelope expired' };
    if (!claims.nonce || String(claims.nonce).length < 16) return { ok: false, code: 'invalid-nonce', error: 'invalid nonce' };
    if (expectedTenantId && claims.tenantId !== expectedTenantId) return { ok: false, code: 'tenant-mismatch', error: 'tenant mismatch' };
    if (expectedDeviceId && claims.deviceId !== expectedDeviceId) return { ok: false, code: 'device-mismatch', error: 'device mismatch' };

    const expectedHash = await wakeActionHashBrowser(claims);
    if (claims.actionHash !== expectedHash) return { ok: false, code: 'action-hash-mismatch', error: 'actionHash mismatch' };
    return { ok: true, claims };
  } catch (err) {
    return { ok: false, code: 'verification-error', error: err?.message || String(err) };
  }
}

async function claimBrowserReplay(storage, nonce, envelopeId, expMs, now) {
  const raw = await storage.get(SPOKE_WAKE_REPLAYS_KEY);
  const map = raw && typeof raw === 'object' ? { ...raw } : {};
  for (const [k, exp] of Object.entries(map)) if (Number(exp) <= now) delete map[k];
  const nKey = `n:${nonce}`;
  const eKey = `e:${envelopeId}`;
  if (map[nKey] || map[eKey]) return false;
  map[nKey] = expMs;
  map[eKey] = expMs;
  await storage.set(SPOKE_WAKE_REPLAYS_KEY, map);
  return true;
}

// A deferred wake (no live tab yet, tab busy, signed out) was never delivered,
// so give its nonce/envelope back: the Spoke may retry the SAME signed envelope
// until its exp. Delivered, failed and policy-denied wakes stay claimed.
async function releaseBrowserReplay(storage, nonce, envelopeId) {
  const raw = await storage.get(SPOKE_WAKE_REPLAYS_KEY);
  const map = raw && typeof raw === 'object' ? { ...raw } : {};
  delete map[`n:${nonce}`];
  delete map[`e:${envelopeId}`];
  await storage.set(SPOKE_WAKE_REPLAYS_KEY, map);
}

export async function getSpokeWakeSettings(storage) {
  const v = await storage.get(SPOKE_WAKE_SETTINGS_KEY);
  const s = v && typeof v === 'object' ? v : {};
  return {
    enabled: s.enabled === true,
    tenantId: typeof s.tenantId === 'string' ? s.tenantId : '',
    deviceId: typeof s.deviceId === 'string' ? s.deviceId : '',
    pinned: s.pinned && s.pinned.keyId && s.pinned.publicKeyJwk ? s.pinned : null,
  };
}

export async function setSpokeWakeSettings(storage, patch = {}) {
  const cur = await getSpokeWakeSettings(storage);
  const next = { ...cur };
  if (typeof patch.enabled === 'boolean') next.enabled = patch.enabled;
  if (typeof patch.tenantId === 'string') next.tenantId = patch.tenantId.trim();
  if (typeof patch.deviceId === 'string') next.deviceId = patch.deviceId.trim();
  if (patch.pinned !== undefined) next.pinned = patch.pinned;
  await storage.set(SPOKE_WAKE_SETTINGS_KEY, next);
  return next;
}

/**
 * Verify and execute ONE signed wake envelope arriving from Spoke.
 * Returns a correlated receipt object for Spoke to decide whether to ACK.
 */
export async function handleSpokeWakeEnvelope(storage, envelope, {
  pinned = null,
  expectedTenantId = null,
  expectedDeviceId = null,
  sendToTab,
  now = Date.now(),
} = {}) {
  const cfg = await getSpokeWakeSettings(storage);
  const pin = pinned || cfg.pinned;
  const tenantId = expectedTenantId || cfg.tenantId || null;
  const deviceId = expectedDeviceId || cfg.deviceId || null;

  const v = await verifyWakeEnvelopeBrowser(envelope, pin, { expectedTenantId: tenantId, expectedDeviceId: deviceId, now });
  if (!v.ok) {
    await logNudge(storage, { now, outcome: 'rejected', reason: v.code });
    return { ok: false, outcome: 'rejected', reason: v.code, detail: v.error };
  }
  const { claims } = v;
  const claimed = await claimBrowserReplay(storage, claims.nonce, claims.envelopeId, claims.exp * 1000, now);
  if (!claimed) {
    await logNudge(storage, { now, mailbox: claims.seatId, cursor: claims.messageId, correlationId: claims.correlationId, outcome: 'rejected', reason: 'replay-rejected' });
    return { ok: false, outcome: 'rejected', reason: 'replay-rejected', correlationId: claims.correlationId, envelopeId: claims.envelopeId };
  }

  const settings = await getNudgeSettings(storage);
  const tabs = await liveTabs(storage, now);
  const matchingTabs = tabs.filter((t) => settings.mailboxes[t.site] === claims.seatId);
  if (!matchingTabs.length) {
    await logNudge(storage, { now, mailbox: claims.seatId, cursor: claims.messageId, correlationId: claims.correlationId, outcome: 'deferred', reason: 'tab-unavailable' });
    await releaseBrowserReplay(storage, claims.nonce, claims.envelopeId);
    return { ok: false, outcome: 'deferred', reason: 'tab-unavailable', correlationId: claims.correlationId, envelopeId: claims.envelopeId };
  }

  const state = await readNudgeState(storage);
  for (const { tabId, site } of matchingTabs) {
    const decision = decideNudge({
      settings,
      state,
      site,
      tabId,
      mailbox: claims.seatId,
      items: [{ id: claims.messageId, subject: '' }],
      now,
    });
    if (!decision.ok) {
      await logNudge(storage, { now, site, tabId, mailbox: claims.seatId, cursor: claims.messageId, correlationId: claims.correlationId, outcome: 'policy-denied', reason: decision.reason });
      return { ok: false, outcome: 'policy-denied', reason: decision.reason, correlationId: claims.correlationId, envelopeId: claims.envelopeId };
    }
    let answer = null;
    try {
      answer = await sendToTab(tabId, {
        type: 'helmion:nudge-try',
        text: nudgeText(claims.seatId), // fixed Guard-authored wake text ONLY
        idleMinutes: settings.idleMinutes,
        correlationId: claims.correlationId,
      });
    } catch { answer = null; }
    if (!answer) {
      await releaseBrowserReplay(storage, claims.nonce, claims.envelopeId);
      return { ok: false, outcome: 'deferred', reason: 'tab-unavailable', correlationId: claims.correlationId, envelopeId: claims.envelopeId };
    }
    if (answer.ok) {
      await recordNudge(storage, { site, tabId, mailbox: claims.seatId, cursor: claims.messageId, now });
      await logNudge(storage, { now, site, tabId, mailbox: claims.seatId, cursor: claims.messageId, correlationId: claims.correlationId, outcome: 'sent', reason: 'spoke-wake-sent' });
      // Browser tab submit NEVER proves Scribe read/reply state; Spoke must
      // verify correlated Scribe receipts independently before ACKing relay.
      return {
        ok: true,
        outcome: 'sent',
        tabId,
        site,
        seatId: claims.seatId,
        messageId: claims.messageId,
        correlationId: claims.correlationId,
        envelopeId: claims.envelopeId,
        messageRead: false,
        replySent: false,
      };
    }
    if (answer.reason === 'busy' || answer.reason === 'browser-logged-out') {
      await logNudge(storage, { now, site, tabId, mailbox: claims.seatId, cursor: claims.messageId, correlationId: claims.correlationId, outcome: 'deferred', reason: answer.reason });
      await releaseBrowserReplay(storage, claims.nonce, claims.envelopeId);
      return { ok: false, outcome: 'deferred', reason: answer.reason, detail: answer.detail || '', correlationId: claims.correlationId, envelopeId: claims.envelopeId };
    }
    await pauseSite(storage, site, now);
    await logNudge(storage, { now, site, tabId, mailbox: claims.seatId, cursor: claims.messageId, correlationId: claims.correlationId, outcome: answer.reason || 'failed', reason: answer.detail || '' });
    return { ok: false, outcome: 'failed', reason: answer.reason || 'failed', detail: answer.detail || '', correlationId: claims.correlationId, envelopeId: claims.envelopeId };
  }
  await releaseBrowserReplay(storage, claims.nonce, claims.envelopeId);
  return { ok: false, outcome: 'deferred', reason: 'tab-unavailable', correlationId: claims.correlationId, envelopeId: claims.envelopeId };
}

/**
 * Fetch and validate the relay's public Ed25519 key from GET {baseUrl}/wake/v1/keys
 * over HTTPS (or localhost for local test). Used for explicit pinning on setup.
 */
export async function fetchRelaySigningKey(baseUrl, { fetchImpl = fetch } = {}) {
  const url = new URL(`${String(baseUrl || '').trim().replace(/\/+$/, '')}/wake/v1/keys`);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && (url.hostname === '127.0.0.1' || url.hostname === 'localhost'))) {
    throw new Error('Relay URL must use https://');
  }
  const res = await fetchImpl(url.toString(), { method: 'GET', headers: { accept: 'application/json' }, credentials: 'omit', cache: 'no-store' });
  if (!res.ok) throw new Error(`Relay key lookup failed (HTTP ${res.status})`);
  const data = await res.json();
  if (!data || typeof data.keyId !== 'string' || !data.publicKeyJwk || data.publicKeyJwk.kty !== 'OKP' || data.publicKeyJwk.crv !== 'Ed25519' || typeof data.publicKeyJwk.x !== 'string') {
    throw new Error('Relay returned an invalid Ed25519 key document');
  }
  return {
    keyId: data.keyId,
    publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: data.publicKeyJwk.x },
  };
}

/**
 * Connect to local Spoke via Chrome Native Messaging (zero TCP ports).
 * Only connects when nativeMessaging optional permission is explicitly granted.
 */
export function connectSpokeNativeBridge(storage, {
  hostName = SPOKE_NATIVE_HOST,
  sendToTab,
  connectNative = null,
  onDisconnect = () => {},
} = {}) {
  const opener = typeof connectNative === 'function'
    ? connectNative
    : (typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.connectNative === 'function'
      ? (name) => chrome.runtime.connectNative(name)
      : null);
  if (!opener) return null;
  const port = opener(hostName);
  port.onMessage.addListener((msg) => {
    if (!msg || msg.type !== 'helmian:spoke-wake' || !msg.envelope) return;
    handleSpokeWakeEnvelope(storage, msg.envelope, { sendToTab }).then((receipt) => {
      try { port.postMessage({ type: 'helmian:spoke-wake-receipt', id: msg.id ?? null, ...receipt }); } catch {}
    });
  });
  port.onDisconnect.addListener(() => {
    if (typeof chrome !== 'undefined' && chrome.runtime) void chrome.runtime.lastError;
    onDisconnect();
  });
  return port;
}

function defaultHasNativeMessagingPermission() {
  return new Promise((resolve) => {
    try {
      if (typeof chrome === 'undefined' || !chrome.permissions || typeof chrome.permissions.contains !== 'function') {
        resolve(false);
        return;
      }
      const r = chrome.permissions.contains({ permissions: ['nativeMessaging'] }, (ok) => {
        if (chrome.runtime) void chrome.runtime.lastError;
        resolve(Boolean(ok));
      });
      if (r && typeof r.then === 'function') r.then((ok) => resolve(Boolean(ok)), () => resolve(false));
    } catch {
      resolve(false);
    }
  });
}

/**
 * Single-instance MV3 Native Messaging bridge manager.
 * - Connects automatically on service worker start / settings enable when
 *   `nativeMessaging` optional permission is granted.
 * - Zero model polling: sits completely idle until Spoke pushes a signed
 *   `helmian:spoke-wake` envelope over the local Named Pipe / Native Host.
 * - Exponential backoff reconnect on disconnect; clean disconnect when disabled.
 */
export function createSpokeNativeBridgeManager(storage, {
  hostName = SPOKE_NATIVE_HOST,
  sendToTab,
  hasPermission = defaultHasNativeMessagingPermission,
  connectNative = null,
  minBackoffMs = 2_000,
  maxBackoffMs = 60_000,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
} = {}) {
  let port = null;
  let state = 'disabled'; // disabled | permission-missing | connected | disconnected
  let lastError = '';
  let backoffMs = minBackoffMs;
  let reconnectTimer = null;

  function clearReconnect() {
    if (reconnectTimer) {
      clearTimer(reconnectTimer);
      reconnectTimer = null;
    }
  }

  function disconnect(nextState = 'disabled') {
    clearReconnect();
    const cur = port;
    port = null;
    state = nextState;
    if (cur && typeof cur.disconnect === 'function') {
      try { cur.disconnect(); } catch {}
    }
  }

  async function sync() {
    const cfg = await getSpokeWakeSettings(storage);
    if (!cfg.enabled) {
      lastError = '';
      disconnect('disabled');
      return status();
    }
    const granted = await Promise.resolve(hasPermission());
    if (!granted) {
      lastError = 'nativeMessaging permission not granted';
      disconnect('permission-missing');
      return status();
    }
    if (port) {
      state = 'connected';
      return status();
    }
    clearReconnect();
    try {
      const opened = connectSpokeNativeBridge(storage, {
        hostName,
        sendToTab,
        connectNative,
        onDisconnect: () => {
          if (port !== opened) return;
          port = null;
          state = 'disconnected';
          const wait = backoffMs;
          backoffMs = Math.min(backoffMs * 2, maxBackoffMs);
          clearReconnect();
          reconnectTimer = setTimer(() => {
            reconnectTimer = null;
            sync().catch(() => {});
          }, wait);
        },
      });
      if (!opened) {
        state = 'disconnected';
        lastError = 'connectNative unavailable';
        return status();
      }
      port = opened;
      state = 'connected';
      lastError = '';
      backoffMs = minBackoffMs;
      return status();
    } catch (err) {
      port = null;
      state = 'disconnected';
      lastError = err?.message || String(err);
      return status();
    }
  }

  function status() {
    return { state, connected: state === 'connected' && Boolean(port), hostName, lastError };
  }

  return { sync, disconnect, status };
}
