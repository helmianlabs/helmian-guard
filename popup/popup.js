// The toolbar popup: what has been flagged, and how to get it out.
//
// It is the only place a user can read the ledger, so it has three jobs and no
// others — show the counts, export the file, clear the log. It never edits an
// entry: a record you can quietly amend is not a record.
//
// Plain script, no bundler, no dependency. Chrome loads this file as written.

const $ = (id) => document.getElementById(id);

function ask(type) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage({ type }, (response) => {
        void chrome.runtime.lastError;
        resolve(response || { ok: false, error: 'the background worker did not answer' });
      });
    } catch (error) {
      resolve({ ok: false, error: error.message });
    }
  });
}

function fmt(iso) {
  if (!iso) return '';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

/** Escapes nothing — everything goes in via textContent, never innerHTML. */
function row(entry) {
  const li = document.createElement('li');
  li.className = entry.kind === 'unsourced-claim' ? 'entry note' : 'entry danger';

  const head = document.createElement('div');
  head.className = 'entry-head';

  const kind = document.createElement('span');
  kind.className = 'kind';
  kind.textContent = entry.kind === 'unsourced-claim'
    ? 'UNSOURCED CLAIM'
    : (entry.kind === 'ai-flag' ? 'AI FLAG' : 'DESTRUCTIVE');
  head.appendChild(kind);

  const when = document.createElement('span');
  when.className = 'when';
  when.textContent = `${fmt(entry.timestamp)} · ${entry.site || 'unknown site'}`;
  head.appendChild(when);

  const actBtn = document.createElement('button');
  actBtn.type = 'button';
  actBtn.textContent = 'Dismiss';
  actBtn.style.marginLeft = 'auto';
  actBtn.style.padding = '2px 8px';
  actBtn.style.fontSize = '11px';
  actBtn.addEventListener('click', () => {
    try {
      const key = `${entry.kind || ''}|${entry.matched || ''}|${entry.text || ''}`;
      const dismissed = JSON.parse(localStorage.getItem('helmion.dismissedEntries') || '[]');
      if (!dismissed.includes(key)) dismissed.push(key);
      localStorage.setItem('helmion.dismissedEntries', JSON.stringify(dismissed.slice(-200)));
    } catch { /* ignore */ }
    li.remove();
  });
  head.appendChild(actBtn);
  li.appendChild(head);

  const text = document.createElement('code');
  text.className = 'entry-text';
  text.textContent = entry.text || '';
  li.appendChild(text);

  const matched = document.createElement('div');
  matched.className = 'matched';
  matched.textContent = entry.matched ? `matched: ${entry.matched}` : '';
  li.appendChild(matched);

  // Says so when the context could not be captured, rather than showing a blank
  // that reads as "nothing was asked".
  const ctx = document.createElement('div');
  ctx.className = 'ctx';
  ctx.textContent = entry.contextCaptured
    ? `you asked: ${entry.query || '(the prompt was not on the page)'}`
    : 'the surrounding conversation could not be captured for this one';
  li.appendChild(ctx);

  return li;
}

async function refresh() {
  const health = await ask('helmion:guard-status');
  const status = health.ok ? health.status : {};
  const protection = status && status.protection;
  const claims = status && status.claims;

  $('protectionDot').className = `status-dot ${protection || 'unknown'}`;
  $('claimsDot').className = `status-dot ${claims || 'unknown'}`;
  $('protectionStatus').textContent = protection === 'active'
    ? 'Active on the most recently checked page.'
    : protection === 'limited'
      ? 'Active in compatibility mode.'
      : protection === 'needs-attention'
        ? 'Needs attention; checks may be incomplete.'
        : 'Open or reload a supported AI page to check.';
  $('claimsStatus').textContent = claims === 'active'
    ? 'Active on the most recently checked page.'
    : claims === 'limited'
      ? 'Active in compatibility mode.'
      : claims === 'unavailable'
        ? 'Temporarily unavailable.'
        : 'Open or reload a supported AI page to check.';
  $('statusHelp').textContent = protection === 'needs-attention'
    ? 'Reload the page. If this status remains, do not rely on Guard for that page.'
    : '';

  const stats = await ask('helmion:ledger-stats');
  if (!stats.ok) {
    $('range').textContent = `Could not read the log: ${stats.error}`;
    return;
  }

  $('statTotal').textContent = stats.stats.total;
  $('statDestructive').textContent = stats.stats.destructive;
  $('statUnsourced').textContent = stats.stats.unsourced;
  $('statFlags').textContent = stats.stats.flags ?? 0;
  $('range').textContent = stats.stats.total
    ? `${fmt(stats.stats.oldest)} → ${fmt(stats.stats.newest)} · ${stats.stats.sites.length} site(s) · cap ${stats.stats.limit}`
    : '';

  const held = await ask('helmion:ledger');
  const list = $('entries');
  list.textContent = '';
  let dismissed = [];
  try { dismissed = JSON.parse(localStorage.getItem('helmion.dismissedEntries') || '[]'); } catch { dismissed = []; }
  const seenKeys = new Set(dismissed);
  const rawEntries = (held.ok ? held.entries : []).slice().reverse();
  const entries = [];
  for (const entry of rawEntries) {
    const key = `${entry.kind || ''}|${entry.matched || ''}|${entry.text || ''}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    entries.push(entry);
    if (entries.length >= 25) break;
  }
  entries.forEach((entry) => list.appendChild(row(entry)));
  $('empty').hidden = entries.length > 0;
}

$('exportBtn').addEventListener('click', async () => {
  const result = await ask('helmion:ledger-export');
  if (!result.ok) {
    $('range').textContent = `Export failed: ${result.error}`;
    return;
  }
  // A blob URL and an anchor. No "downloads" permission is needed for this, so
  // the extension keeps its single-permission promise.
  const blob = new Blob([JSON.stringify(result.bundle, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `helmion-guard-log-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
});

// Clearing is destructive and takes two clicks. The same reasoning as masking a
// dangerous code block: one deliberate confirmation before something is gone.
$('clearBtn').addEventListener('click', () => { $('confirm').hidden = false; });
$('cancelClear').addEventListener('click', () => { $('confirm').hidden = true; });
$('confirmClear').addEventListener('click', async () => {
  await ask('helmion:ledger-clear');
  $('confirm').hidden = true;
  refresh();
});

// OPT-IN cloud upload settings. Off by default; the background worker only
// uploads when this is enabled AND a device token is set. See
// background/upload.js — this UI needs Sam's manual browser testing.
function askWithPayload(type, payload) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage({ type, ...payload }, (response) => {
        void chrome.runtime.lastError;
        resolve(response || { ok: false, error: 'the background worker did not answer' });
      });
    } catch (error) {
      resolve({ ok: false, error: error.message });
    }
  });
}

async function refreshUploadSettings() {
  const result = await askWithPayload('helmion:guard-upload-settings', { settings: {} });
  if (result.ok && result.settings) {
    $('uploadEnabled').checked = result.settings.enabled === true;
    $('uploadStatus').textContent = result.settings.enabled
      ? (result.settings.hasToken ? 'Upload enabled. New findings will be sent to your Helmian cloud.' : 'Upload enabled, but no device token is set — nothing will be sent.')
      : 'Upload is off. Findings stay on this machine.';
  }
}

$('uploadSave').addEventListener('click', async () => {
  const result = await askWithPayload('helmion:guard-upload-settings', {
    settings: { enabled: $('uploadEnabled').checked, deviceToken: $('uploadToken').value },
  });
  if (!result.ok) { $('uploadStatus').textContent = `Settings not saved: ${result.error}`; return; }
  $('uploadToken').value = '';
  await refreshUploadSettings();
});

$('uploadNow').addEventListener('click', async () => {
  $('uploadStatus').textContent = 'Uploading…';
  const result = await ask('helmion:guard-upload');
  if (!result.ok) { $('uploadStatus').textContent = `Upload failed: ${result.error}`; return; }
  if (result.skipped) { $('uploadStatus').textContent = result.skipped === 'not-enabled' ? 'Upload is off — enable it above first.' : 'No device token set — save one above first.'; return; }
  $('uploadStatus').textContent = result.uploaded
    ? `Uploaded ${result.uploaded} finding${result.uploaded === 1 ? '' : 's'}${result.remaining ? `, ${result.remaining} remaining` : ''}.`
    : 'Nothing new to upload.';
});

refresh();
refreshUploadSettings();

// ─── Executive Guard and Flags settings (opt-in, off by default) ────────────
//
// Both need a host permission for the URL the user typed. It is requested
// here, inside the click, because Chrome and Firefox only grant optional
// permissions from a user gesture. Nothing is requested at install.
// NEEDS A REAL-BROWSER CHECK: the permission prompt and pairing flow are
// tested only through the worker in Node, not clicked in Chrome/Firefox/Edge.

function originFor(value) {
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.hostname}/*`;
  } catch {
    return null;
  }
}

function requestOrigin(value) {
  const origin = originFor(value);
  if (!origin) return Promise.resolve(false);
  return new Promise((resolve) => {
    try {
      if (!chrome.permissions || typeof chrome.permissions.request !== 'function') { resolve(false); return; }
      const result = chrome.permissions.request({ origins: [origin] }, (granted) => {
        void chrome.runtime.lastError;
        resolve(Boolean(granted));
      });
      if (result && typeof result.then === 'function') result.then((g) => resolve(Boolean(g)), () => resolve(false));
    } catch {
      resolve(false);
    }
  });
}

async function refreshExecutiveSettings() {
  const result = await askWithPayload('helmion:executive-settings', { settings: {} });
  if (!result.ok || !result.settings) return;
  const s = result.settings;
  $('execEnabled').checked = s.enabled === true;
  $('execUrl').value = s.serverUrl || '';
  const pairedNow = Boolean(s.enabled && s.paired);
  const execUrlRow = typeof $('execUrl').closest === 'function' ? $('execUrl').closest('label') : null;
  const execTokenRow = typeof $('execToken').closest === 'function' ? $('execToken').closest('label') : null;
  if (execUrlRow) execUrlRow.hidden = pairedNow;
  if (execTokenRow) execTokenRow.hidden = pairedNow;
  $('execSave').hidden = pairedNow;
  $('execStatus').textContent = !s.enabled
    ? 'Off. Guard decides on this computer.'
    : !s.paired
      ? 'On, but not paired yet. Decisions stay local until pairing succeeds.'
      : `On and paired ✓ (Key id ${s.keyId}).`;
}

$('execSave').addEventListener('click', async () => {
  const url = $('execUrl').value.trim();
  const enabled = $('execEnabled').checked;
  const permPromise = (enabled && url) ? requestOrigin(url) : Promise.resolve(true);
  const saved = await askWithPayload('helmion:executive-settings', {
    settings: { enabled, serverUrl: url, deviceToken: $('execToken').value || undefined },
  });
  if (!saved.ok) { $('execStatus').textContent = `Not saved: ${saved.error}`; return; }
  $('execToken').value = '';
  if (enabled && url) {
    const granted = await permPromise;
    if (!granted) { $('execStatus').textContent = 'Settings saved, but permission to reach that server was not granted.'; return; }
    const pair = await ask('helmion:executive-pair');
    if (!pair.ok) { $('execStatus').textContent = `Saved, but pairing failed: ${pair.error}`; return; }
  }
  await refreshExecutiveSettings();
});

async function refreshFlagsSettings() {
  const result = await askWithPayload('helmion:flags-settings', { settings: {} });
  if (!result.ok || !result.settings) return null;
  const s = result.settings;
  $('flagsEnabled').checked = s.enabled === true;
  $('flagsUrl').value = s.baseUrl || '';
  $('flagsScan').checked = s.scanBeforeSend === true;
  $('flagsBudget').value = String(s.dailyBudget || 100);
  $('flagsKey').placeholder = s.hasKey ? 'Key saved (paste a new one to replace it)' : 'smk_… (shown once on your dashboard)';
  let text;
  if (!s.enabled) text = 'Off. Flags are shown and logged on this computer only.';
  else if (!s.baseUrl || !s.hasKey) text = 'On, but the server URL or API key is missing, so nothing is sent.';
  else if (s.keyRejected) text = 'The Flags server refused the API key (wrong, revoked, or missing a scope). Paste a new key.';
  else if (s.pausedUntil) text = `The Flags account hit its daily call limit. Paused until ${new Date(s.pausedUntil).toLocaleString()}.`;
  else text = `On. ${s.callsToday} of ${s.dailyBudget} calls used today.`;
  if (s.queued) text += ` ${s.queued} waiting to be sent.`;
  if (s.lastError && s.enabled && !s.keyRejected && !s.pausedUntil) text += ` Last problem: ${s.lastError}`;
  $('flagsStatus').textContent = text;
  return s;
}

function renderAlerts(result) {
  const list = $('flagsAlerts');
  list.replaceChildren();
  if (!result || !result.ok && !result.alerts) { $('flagsAlertsStatus').textContent = 'Could not check.'; return; }
  const alerts = result.alerts || [];
  for (const a of alerts) {
    // textContent only: alert text comes from the server.
    const li = document.createElement('li');
    li.className = `alert sev-${a.severity}`;
    const head = document.createElement('strong');
    head.textContent = `${a.severity.toUpperCase()} · ${a.category}${a.source_ai ? ` · ${a.source_ai}` : ''}`;
    const reason = document.createElement('div');
    reason.textContent = a.reason;
    li.append(head, reason);
    if (a.excerpt) { const ex = document.createElement('div'); ex.className = 'muted'; ex.textContent = a.excerpt; li.append(ex); }
    const when = document.createElement('div'); when.className = 'muted';
    when.textContent = a.created_at ? new Date(a.created_at).toLocaleString() : '';
    li.append(when);
    list.append(li);
  }
  const skipped = {
    'not-enabled': 'Reporting is off.', 'no-url': 'No server URL set.', 'no-key': 'No API key set.',
    'key-rejected': 'The API key was refused.', 'daily-limit': 'Paused: daily call limit.', budget: 'Daily call budget used up.',
  }[result.skipped];
  $('flagsAlertsStatus').textContent = skipped
    || (alerts.length ? `${result.unseen || 0} new. Last checked ${result.polledAt ? new Date(result.polledAt).toLocaleTimeString() : 'never'}.` : 'No high or critical flags.');
}

async function refreshAlerts(force) {
  const result = await askWithPayload('helmion:flags-alerts', { options: { force } });
  renderAlerts(result);
  // Opening the popup counts as seeing them.
  if (result && result.ok && result.unseen) askWithPayload('helmion:flags-alerts', { options: { markSeen: true } });
}

$('flagsSave').addEventListener('click', async () => {
  const url = $('flagsUrl').value.trim();
  if ($('flagsEnabled').checked && url) {
    const granted = await requestOrigin(url);
    if (!granted) { $('flagsStatus').textContent = 'Permission to reach that URL was not granted, so nothing was saved.'; return; }
  }
  const budget = $('flagsBudget').value.trim();
  const saved = await askWithPayload('helmion:flags-settings', {
    settings: {
      enabled: $('flagsEnabled').checked,
      baseUrl: url,
      apiKey: $('flagsKey').value || undefined,
      scanBeforeSend: $('flagsScan').checked,
      dailyBudget: budget ? Number(budget) : undefined,
    },
  });
  // The key field is cleared whatever happened; it is never shown again.
  $('flagsKey').value = '';
  if (!saved.ok) { $('flagsStatus').textContent = `Not saved: ${saved.error}`; return; }
  await refreshFlagsSettings();
});

$('flagsRefresh').addEventListener('click', () => refreshAlerts(true));

refreshExecutiveSettings();
refreshFlagsSettings().then((s) => { if (s && s.enabled) refreshAlerts(false); });


// ─── Helmian approvals pop-up ────────────────────────────────────────────────
// The list and the decisions belong to the door (door.helmian.cloud); this
// only renders what the worker reports and sends back the one tap. The
// passphrase is read from the field, handed to the worker in one message and
// cleared from the field immediately — it is never stored anywhere.
function requestDoorPermission() {
  return new Promise((resolve) => {
    try {
      if (!chrome.permissions || typeof chrome.permissions.request !== 'function') { resolve(true); return; }
      const r = chrome.permissions.request({ origins: ['https://door.helmian.cloud/*'] }, (g) => { void chrome.runtime.lastError; resolve(Boolean(g)); });
      if (r && typeof r.then === 'function') r.then((g) => resolve(Boolean(g)), () => resolve(false));
    } catch { resolve(false); }
  });
}

function approvalRow(item) {
  const li = document.createElement('li');
  li.className = 'alert approval-row';

  const sum = document.createElement('div');
  sum.className = 'approval-sum';
  sum.textContent = item.summary || 'Action';
  li.appendChild(sum);

  if (item.meta) {
    const meta = document.createElement('div');
    meta.className = 'matched';
    meta.textContent = item.meta;
    li.appendChild(meta);
  }

  const actions = document.createElement('div');
  actions.className = 'actions';
  const approve = document.createElement('button');
  approve.type = 'button';
  approve.textContent = 'Approve';
  approve.addEventListener('click', () => decideFromPopup(item.id, 'approve', [approve, deny]));
  const deny = document.createElement('button');
  deny.type = 'button';
  deny.textContent = 'Deny';
  deny.addEventListener('click', () => decideFromPopup(item.id, 'deny', [approve, deny]));
  actions.appendChild(approve);
  actions.appendChild(deny);
  li.appendChild(actions);
  return li;
}

function renderApprovals(r) {
  const status = $('approvalsStatus');
  const list = $('approvalsList');
  list.textContent = '';
  if (!r || !r.ok && !r.view) {
    $('approvalsSignIn').hidden = true; // Helmian passphrase form stays hidden (Troy, Dec 18)
    status.textContent = (r && r.error) || 'Approvals could not be loaded.';
    return;
  }
  const view = r.view || {};
  if (view.session !== 'in') {
    $('approvalsSignIn').hidden = true; // Helmian passphrase form stays hidden (Troy, Dec 18)
    status.textContent = view.lastError || 'Sign in to see what is waiting for your decision.';
    return;
  }
  $('approvalsSignIn').hidden = true;
  for (const item of view.items || []) list.appendChild(approvalRow(item));
  if (r.error) status.textContent = r.error;
  else if (view.state === 'unavailable') status.textContent = view.lastError || 'Approvals are unavailable right now. Please try again.';
  else if (view.flash) status.textContent = view.flash;
  else if ((view.items || []).length === 0) status.textContent = 'Nothing is waiting for a decision.';
  else status.textContent = `${view.count} waiting for your decision.`;
}

async function decideFromPopup(id, verdict, buttons) {
  for (const b of buttons) b.disabled = true;
  const r = await askWithPayload('helmion:approvals-decide', { id, verdict });
  renderApprovals(r);
}

async function refreshApprovals(force) {
  renderApprovals(await askWithPayload('helmion:approvals-view', { options: { force: force === true } }));
}

$('approvalsSignInBtn').addEventListener('click', async () => {
  const field = $('approvalsPassphrase');
  const passphrase = field.value;
  if (!passphrase) { $('approvalsStatus').textContent = 'Type your Scribe passphrase first.'; return; }
  if (!await requestDoorPermission()) { $('approvalsStatus').textContent = 'Permission to reach the approvals door was not granted, so sign-in did not happen.'; return; }
  field.value = '';
  $('approvalsStatus').textContent = 'Signing in…';
  renderApprovals(await askWithPayload('helmion:approvals-signin', { passphrase }));
});
$('approvalsPassphrase').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('approvalsSignInBtn').click(); });

// Opening the pop-up always forces a live refresh: a decision made on
// another surface (the door page on a phone) must clear this display the
// moment it is opened, not when the gated alarm poll next falls due.
refreshApprovals(true);

// ─── Scribe approvals pop-up (1.4.0) ────────────────────────────────────────
// Dedicated client for Scribe's own approvals door (scribe.dairyforge.com).
// Separate session, separate passphrase, never mixed with Helmian approvals.
function requestScribeDoorPermission() {
  return new Promise((resolve) => {
    try {
      if (!chrome.permissions || typeof chrome.permissions.request !== 'function') { resolve(true); return; }
      const r = chrome.permissions.request({ origins: ['https://scribe.dairyforge.com/*'] }, (g) => { void chrome.runtime.lastError; resolve(Boolean(g)); });
      if (r && typeof r.then === 'function') r.then((g) => resolve(Boolean(g)), () => resolve(false));
    } catch { resolve(false); }
  });
}

function scribeApprovalRow(item) {
  const li = document.createElement('li');
  li.className = 'alert approval-row';

  const sum = document.createElement('div');
  sum.className = 'approval-sum';
  sum.textContent = item.summary || 'Action';
  li.appendChild(sum);

  if (item.meta) {
    const meta = document.createElement('div');
    meta.className = 'matched';
    meta.textContent = item.meta;
    li.appendChild(meta);
  }

  const actions = document.createElement('div');
  actions.className = 'actions';
  const buttons = [];
  const approve = document.createElement('button');
  approve.type = 'button';
  approve.className = 'approve-btn';
  approve.textContent = 'Approve';
  buttons.push(approve);
  let always = null;
  if (item.canAlwaysAllow !== false) {
    always = document.createElement('button');
    always.type = 'button';
    always.className = 'always-btn';
    always.textContent = 'Always approve';
    buttons.push(always);
  }
  const deny = document.createElement('button');
  deny.type = 'button';
  deny.className = 'danger-btn';
  deny.textContent = 'Deny';
  buttons.push(deny);
  approve.addEventListener('click', () => decideScribeFromPopup(item.id, 'approve', buttons));
  if (always) always.addEventListener('click', () => decideScribeFromPopup(item.id, 'always-allow', buttons));
  deny.addEventListener('click', () => decideScribeFromPopup(item.id, 'deny', buttons));
  actions.appendChild(approve);
  if (always) actions.appendChild(always);
  actions.appendChild(deny);
  li.appendChild(actions);
  return li;
}

function renderScribeApprovals(r) {
  const status = $('scribeApprovalsStatus');
  const list = $('scribeApprovalsList');
  const signIn = $('scribeApprovalsSignIn');
  if (!status || !list || !signIn) return;
  list.textContent = '';
  if (!r || (!r.ok && !r.view)) {
    signIn.hidden = false;
    status.textContent = (r && r.error) || 'Scribe approvals could not be loaded.';
    return;
  }
  const view = r.view || {};
  if (view.session !== 'in') {
    signIn.hidden = false;
    status.textContent = view.lastError || 'Sign in to see waiting Scribe actions.';
    return;
  }
  signIn.hidden = true;
  for (const item of view.items || []) list.appendChild(scribeApprovalRow(item));
  if (r.error) status.textContent = r.error;
  else if (view.state === 'unavailable') status.textContent = view.lastError || 'Scribe approvals are unavailable right now.';
  else if (view.flash) status.textContent = view.flash;
  else if ((view.items || []).length === 0) status.textContent = 'Nothing is waiting for a decision.';
  else status.textContent = `${view.count} waiting for your decision.`;
}

async function decideScribeFromPopup(id, verdict, buttons) {
  for (const b of buttons) b.disabled = true;
  const r = await askWithPayload('helmion:scribe-approvals-decide', { id, verdict });
  renderScribeApprovals(r);
}

async function refreshScribeApprovals(force) {
  if (!$('scribeApprovals')) return;
  renderScribeApprovals(await askWithPayload('helmion:scribe-approvals-view', { options: { force: force === true } }));
}

if ($('scribeApprovalsSignInBtn')) {
  $('scribeApprovalsSignInBtn').addEventListener('click', async () => {
    const field = $('scribeApprovalsPassphrase');
    const passphrase = field ? field.value : '';
    if (!passphrase) { $('scribeApprovalsStatus').textContent = 'Type your Scribe passphrase first.'; return; }
    if (!await requestScribeDoorPermission()) { $('scribeApprovalsStatus').textContent = 'Permission to reach Scribe was not granted, so sign-in did not happen.'; return; }
    if (field) field.value = '';
    $('scribeApprovalsStatus').textContent = 'Signing in…';
    renderScribeApprovals(await askWithPayload('helmion:scribe-approvals-signin', { passphrase }));
  });
}
if ($('scribeApprovalsPassphrase')) {
  $('scribeApprovalsPassphrase').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && $('scribeApprovalsSignInBtn')) $('scribeApprovalsSignInBtn').click();
  });
}
refreshScribeApprovals(true);

// ─── PC approvals pop-up ────────────────────────────────────────────────────
// The Helmian app's own approvals: actions an AI asked the Executive Guard
// to run on this PC, decided through Helmian's proxy by the worker
// (background/pc-approvals-client.js). This section only renders what the
// worker reports and sends back the one tap, the same habit as the Scribe
// section above — but the two lists are separate in everything: a different
// server, different state, a different sign-in. This road rides on the
// browser's own Helmian session; the extension holds no credential for it,
// and when the session is missing the sign-in happens on the website, never
// here. A decision reads as done only when the refreshed list the worker
// returns no longer carries the item; a failed decision shows one plain
// line and leaves the item waiting. Closing this pop-up decides nothing,
// and a decision already sent belongs to the worker, not this page.

function pcExpiryText(expiresAt) {
  if (!expiresAt) return '';
  const ms = Date.parse(expiresAt) - Date.now();
  if (Number.isNaN(ms)) return '';
  if (ms <= 0) return 'expired';
  const mins = Math.round(ms / 60000);
  if (mins < 1) return 'expires in under a minute';
  if (mins < 60) return `expires in ${mins}m`;
  const hours = Math.floor(mins / 60);
  const rest = mins % 60;
  if (hours < 24) return rest ? `expires in ${hours}h ${rest}m` : `expires in ${hours}h`;
  const days = Math.floor(hours / 24);
  const dayRest = hours % 24;
  return dayRest ? `expires in ${days}d ${dayRest}h` : `expires in ${days}d`;
}

function pcApprovalRow(item) {
  const li = document.createElement('li');
  li.className = 'alert approval-row';

  const sum = document.createElement('div');
  sum.className = 'approval-sum';
  sum.textContent = item.summary || 'Action';
  li.appendChild(sum);

  const metaParts = [];
  if (item.tool) metaParts.push(item.tool);
  if (item.site) metaParts.push(item.site);
  const left = pcExpiryText(item.expiresAt);
  if (left) metaParts.push(left);
  if (metaParts.length) {
    const meta = document.createElement('div');
    meta.className = 'matched';
    meta.textContent = metaParts.join(' · ');
    li.appendChild(meta);
  }

  const actions = document.createElement('div');
  actions.className = 'actions';
  const approve = document.createElement('button');
  approve.type = 'button';
  approve.textContent = 'Approve';
  approve.addEventListener('click', () => decidePcFromPopup(item.id, 'approve', [approve, deny]));
  const deny = document.createElement('button');
  deny.type = 'button';
  deny.textContent = 'Deny';
  deny.addEventListener('click', () => decidePcFromPopup(item.id, 'deny', [approve, deny]));
  actions.appendChild(approve);
  actions.appendChild(deny);
  li.appendChild(actions);
  return li;
}

function renderPcApprovals(r) {
  const status = $('pcApprovalsStatus');
  const list = $('pcApprovalsList');
  list.textContent = '';
  if (!r || (!r.ok && !r.view)) {
    $('pcSignInBtn').hidden = true;
    status.textContent = (r && r.error) || 'PC approvals could not be loaded.';
    return;
  }
  const view = r.view || {};
  const items = view.items || [];
  $('pcSignInBtn').hidden = view.state !== 'signed-out';
  if (view.state !== 'signed-out') {
    for (const item of items) list.appendChild(pcApprovalRow(item));
  }
  if (r.error) { status.textContent = r.error; return; }
  if (view.state === 'signed-out') {
    status.textContent = view.lastError || 'Please sign in to Helmian.';
  } else if (view.state === 'not-owner') {
    status.textContent = view.lastError || "PC actions are approved by the PC owner's account.";
  } else if (view.state === 'unavailable') {
    // A stale list is labelled with the time OF the list, never shown as
    // current — the same wording the approvals window is planned to use.
    const when = view.updatedAt ? new Date(view.updatedAt).toLocaleTimeString() : '';
    const staleLine = when ? `Showing the last list from ${when}.` : 'Showing the last list.';
    status.textContent = view.lastError ? `${staleLine} ${view.lastError}` : staleLine;
  } else if (items.length === 0) {
    status.textContent = 'Nothing is waiting for a decision.';
  } else {
    status.textContent = `${view.count} waiting for your decision.`;
  }
}

async function decidePcFromPopup(id, verdict, buttons) {
  for (const b of buttons) b.disabled = true;
  const r = await askWithPayload('helmion:pc-approvals-decide', { id, verdict });
  renderPcApprovals(r);
}

async function refreshPcApprovals(force) {
  renderPcApprovals(await askWithPayload('helmion:pc-approvals-view', { options: { force: force === true } }));
}

$('pcSignInBtn').addEventListener('click', () => {
  try {
    chrome.tabs.create({ url: 'https://helmian.cloud/app#approvals' });
  } catch { /* the status line above already says what to do */ }
});

// The approvals window (Bite 5): the worker opens it, or brings the one
// already standing forward — there is only ever one. This button only
// asks; opening the window decides nothing, and neither does closing it.
$('pcWindowBtn').addEventListener('click', async () => {
  const r = await ask('helmion:pc-approvals-open-window');
  if (!r || !r.ok) {
    $('pcApprovalsStatus').textContent = (r && r.error) || 'The approvals window could not be opened.';
  }
});

// The knock's permission (Bite 4). The worker knocks once when a PC
// action starts waiting (background/worker.js), but only when the
// notifications permission is granted — and that permission is optional,
// asked for only from a click in this pop-up, never at install and never
// by the worker. This row is that ask: it shows only while the permission
// is missing, and once granted it stays away. When the browser cannot
// say whether the permission is held, the row stays hidden rather than
// offering a button that cannot work.
function pcNotificationsGranted() {
  return new Promise((resolve) => {
    try {
      if (!chrome.permissions || typeof chrome.permissions.contains !== 'function') { resolve(null); return; }
      const r = chrome.permissions.contains({ permissions: ['notifications'] }, (ok) => { void chrome.runtime.lastError; resolve(Boolean(ok)); });
      if (r && typeof r.then === 'function') r.then((ok) => resolve(Boolean(ok)), () => resolve(null));
    } catch { resolve(null); }
  });
}

async function refreshPcAlertsRow() {
  const rowEl = $('pcAlertsRow');
  if (!rowEl) return;
  rowEl.hidden = (await pcNotificationsGranted()) !== false;
}

$('pcAlertsBtn').addEventListener('click', async () => {
  // requestNotifications is the Scribe door-knock section's helper below:
  // one permissions.request inside the click, as Chrome requires the ask
  // to ride on a user gesture. A refused ask leaves the row showing, so
  // it can be tried again; nothing else changes either way.
  if (await requestNotifications()) $('pcAlertsRow').hidden = true;
});

refreshPcAlertsRow();
// Forced on open for the same reason as the door road above: what this
// section shows must be the live list, never a stored one gone stale.
refreshPcApprovals(true);

// ─── Scribe door-knock ──────────────────────────────────────────────────────
function requestNotifications() {
  return new Promise((resolve) => {
    try {
      if (!chrome.permissions || typeof chrome.permissions.request !== 'function') { resolve(false); return; }
      const r = chrome.permissions.request({ permissions: ['notifications'] }, (g) => { void chrome.runtime.lastError; resolve(Boolean(g)); });
      if (r && typeof r.then === 'function') r.then((g) => resolve(Boolean(g)), () => resolve(false));
    } catch { resolve(false); }
  });
}
const SCRIBE_STATE_TEXT = {
  'not-installed': 'Mailbox not set up yet on the Scribe server. Guard will check again in 15 minutes.',
  'feature-off': 'Not deployed yet: the Scribe server answered 404 for the unread-mail address. Guard checks again in 15 minutes.',
  'insufficient-scope': 'Scribe refused the mailbox check because the OAuth connection lacks the required read scope. Reconnect after updating Scribe Door.',
  reconnect: 'Scribe did not accept the token. Reconnect Scribe by pasting a new one.',
};
async function loadScribe() {
  const r = await askWithPayload('helmion:scribe-settings', { settings: {} });
  if (!r || !r.ok) return;
  const s = r.settings;
  $('scribeEnabled').checked = s.enabled === true;
  $('scribeUrl').value = s.baseUrl || '';
  $('scribeMailboxes').value = (s.mailboxes || []).join(', ');
  $('scribeLegacy').checked = s.includeLegacy === true;
  $('scribeNotify').checked = s.notify === true;
  $('scribeBadge').checked = s.showBadge === true;
  if ($('scribeUnreadPath')) $('scribeUnreadPath').value = s.unreadPath || '/mailbox/unread';
  const isSignedIn = Boolean(s.signedIn);
  const scribeUrlRow = typeof $('scribeUrl').closest === 'function' ? $('scribeUrl').closest('label') : null;
  if (scribeUrlRow) scribeUrlRow.hidden = isSignedIn;
  $('scribeSignIn').hidden = isSignedIn;
  $('scribeSignOut').hidden = !isSignedIn;
  $('scribeAuth').textContent = isSignedIn
    ? 'Signed in ✓ (read-only).'
    : (s.hasToken
      ? 'Using a pasted token (fallback).'
      : (s.authError ? `Not signed in — ${s.authError}` : 'Not signed in.'));
  $('scribeToken').placeholder = s.hasToken ? 'Token saved (paste a new one to replace it)' : 'MAILBOX_STATUS_TOKEN or smk_… (mailbox.read)';
  renderInbox(await askWithPayload('helmion:scribe-inbox', { options: {} }));
}
function renderInbox(r) {
  const list = $('scribeInbox');
  list.textContent = '';
  if (!r || !r.ok) return;
  if (SCRIBE_STATE_TEXT[r.serverState]) { $('scribeStatus').textContent = SCRIBE_STATE_TEXT[r.serverState]; }
  else if (r.offline) { $('scribeStatus').textContent = 'Offline. Guard will check again when you are back online.'; }
  else { $('scribeStatus').textContent = `${r.unread || 0} unread.`; }
  for (const m of r.mailboxes || []) {
    const li = document.createElement('li');
    const head = document.createElement('div');
    const note = m.state === 'bad-name'
      ? ' (Scribe does not know this mailbox name)'
      : m.state === 'insufficient-scope'
        ? ' (insufficient OAuth scope)'
        : m.state === 'unauthorized'
          ? ' (unauthorized — reconnect Scribe)'
          : m.state === 'error'
            ? ' (last check failed, retrying)'
            : '';
    head.textContent = `${m.mailbox}: ${m.unread} unread${m.legacyCount != null ? ` · ${m.legacyCount} legacy` : ''}${note}`;
    li.append(head);
    for (const x of m.recent || []) {
      const row = document.createElement('div');
      row.className = 'muted';
      row.textContent = `${x.priority === 'high' || x.priority === 'urgent' ? '! ' : ''}${x.from}: ${x.subject}`;
      li.append(row);
    }
    if (m.site && m.unread) {
      const b = document.createElement('button');
      b.type = 'button'; b.textContent = `Open ${m.mailbox} to read`;
      b.addEventListener('click', () => askWithPayload('helmion:scribe-nudge', { mailbox: m.mailbox }));
      li.append(b);
    }
    list.append(li);
  }
}
$('scribeSave').addEventListener('click', async () => {
  const url = $('scribeUrl').value.trim();
  const enabled = $('scribeEnabled').checked;
  const permPromise = (enabled && url) ? requestOrigin(url) : Promise.resolve(true);
  const saved = await askWithPayload('helmion:scribe-settings', { settings: {
    enabled, baseUrl: url, token: $('scribeToken').value || undefined,
    mailboxes: $('scribeMailboxes').value, includeLegacy: $('scribeLegacy').checked, notify: $('scribeNotify').checked, showBadge: $('scribeBadge').checked, ...($('scribeUnreadPath') ? { unreadPath: $('scribeUnreadPath').value } : {}),
  } });
  $('scribeToken').value = '';
  if (!saved || !saved.ok) { $('scribeStatus').textContent = `Not saved: ${saved && saved.error}`; return; }
  if (enabled && url) {
    const granted = await permPromise;
    if (!granted) { $('scribeStatus').textContent = 'Settings saved, but permission to reach that URL was not granted.'; return; }
    if ($('scribeNotify').checked) await requestNotifications();
  }
  $('scribeStatus').textContent = 'Saved.';
});
$('scribeRefresh').addEventListener('click', async () => renderInbox(await askWithPayload('helmion:scribe-inbox', { options: { force: true } })));
loadScribe();

// ─── Scribe sign-in (OAuth, no pasted key) ─────────────────────────────────
// ONE permissions.request in the click (a second await would lose the user
// gesture in Chrome): the Scribe origin plus, on Chrome/Edge, the optional
// 'identity' permission. On Firefox 'identity' is an install-time permission.
function requestSignInPermissions(url) {
  const origin = originFor(url);
  if (!origin) return Promise.resolve(false);
  const want = { origins: [origin] };
  return new Promise((resolve) => {
    try {
      if (!chrome.permissions || typeof chrome.permissions.request !== 'function') { resolve(false); return; }
      const result = chrome.permissions.request(want, (g) => { void chrome.runtime.lastError; resolve(Boolean(g)); });
      if (result && typeof result.then === 'function') result.then((g) => resolve(Boolean(g)), () => resolve(false));
    } catch { resolve(false); }
  });
}
$('scribeSignIn').addEventListener('click', async () => {
  const url = $('scribeUrl').value.trim();
  if (!url) { $('scribeAuth').textContent = 'Enter and save the Scribe URL first.'; return; }
  const permPromise = requestSignInPermissions(url);
  const savePromise = askWithPayload('helmion:scribe-settings', { settings: { baseUrl: url } });
  const [granted] = await Promise.all([permPromise, savePromise]);
  if (!granted) { $('scribeAuth').textContent = 'Sign-in needs permission to reach Scribe and to open its sign-in window.'; return; }
  $('scribeAuth').textContent = 'Opening the Scribe sign-in window…';
  const r = await askWithPayload('helmion:scribe-signin', { action: 'signin' });
  $('scribeAuth').textContent = r && r.ok ? 'Signed in ✓ (read-only).' : `Not signed in — ${r && r.error}`;
});
$('scribeSignOut').addEventListener('click', async () => {
  await askWithPayload('helmion:scribe-signin', { action: 'signout' });
  $('scribeAuth').textContent = 'Signed out.';
});

// ─── Auto-nudge ────────────────────────────────────────────────────────────
const NUDGE_SITES = ['chatgpt.com', 'claude.ai', 'grok.com', 'gemini.google.com', 'chat.mistral.ai'];
function renderNudge(r) {
  if (!r || !r.ok) { $('nudgeStatus').textContent = `Could not load: ${r && r.error}`; return; }
  const s = r.settings;
  $('nudgeEnabled').checked = s.enabled; $('nudgeKilled').checked = s.killed;
  for (const site of NUDGE_SITES) {
    const el = $(`nudgeSite-${site}`);
    if (el) el.checked = s.sites[site] === true;
  }
  $('nudgeIdle').value = s.idleMinutes; $('nudgeCap').value = s.dailyCapPerSite;
  const pausedEl = $('nudgePaused');
  if (pausedEl) {
    pausedEl.textContent = '';
    const entries = Object.entries(r.pausedSites || {});
    pausedEl.hidden = entries.length === 0;
    for (const [site, info] of entries) {
      const li = document.createElement('li');
      const untilText = info && info.until ? new Date(info.until).toLocaleTimeString() : 'later';
      const misses = info && info.failures ? ` · ${info.failures} miss${info.failures === 1 ? '' : 'es'}` : '';
      const span = document.createElement('span');
      span.textContent = `${site} paused until ${untilText}${misses} `;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'Resume';
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        const res = await askWithPayload('helmion:nudge-settings', { clearPause: site, settings: {} });
        renderNudge(res);
        if (res && res.ok) $('nudgeStatus').textContent = `Resumed ${site}.`;
      });
      li.append(span, btn);
      pausedEl.appendChild(li);
    }
  }
  const list = $('nudgeLog'); list.textContent = '';
  for (const row of r.log || []) {
    const li = document.createElement('li');
    li.textContent = `${row.at.slice(0, 16).replace('T', ' ')} ${row.site} → ${row.mailbox}: ${row.outcome}${row.reason && row.reason !== row.outcome ? ` (${row.reason})` : ''}`;
    list.appendChild(li);
  }
}
async function loadNudge() { renderNudge(await askWithPayload('helmion:nudge-settings', { settings: {} })); }
$('nudgeSave').addEventListener('click', async () => {
  const sites = {};
  for (const site of NUDGE_SITES) {
    const el = $(`nudgeSite-${site}`);
    sites[site] = el ? el.checked : false;
  }
  const r = await askWithPayload('helmion:nudge-settings', { settings: {
    enabled: $('nudgeEnabled').checked, killed: $('nudgeKilled').checked, sites,
    idleMinutes: Number($('nudgeIdle').value), dailyCapPerSite: Number($('nudgeCap').value),
  } });
  renderNudge(r);
  if (r && r.ok) $('nudgeStatus').textContent = 'Saved.';
});
loadNudge();

// ─── Event-driven Spoke Doorbell (Native Messaging) ────────────────────────
function requestNativeMessagingPermission() {
  return new Promise((resolve) => {
    try {
      if (!chrome.permissions || typeof chrome.permissions.request !== 'function') { resolve(false); return; }
      const r = chrome.permissions.request({ permissions: ['nativeMessaging'] }, (g) => { void chrome.runtime.lastError; resolve(Boolean(g)); });
      if (r && typeof r.then === 'function') r.then((g) => resolve(Boolean(g)), () => resolve(false));
    } catch { resolve(false); }
  });
}
function renderSpokeWake(r) {
  if (!$('spokeWakeStatus')) return;
  if (!r || !r.ok) { $('spokeWakeStatus').textContent = `Could not load: ${r && r.error}`; return; }
  const s = r.settings || {};
  const b = r.bridge || {};
  $('spokeWakeEnabled').checked = s.enabled === true;
  if (s.tenantId) $('spokeTenantId').value = s.tenantId;
  if (s.deviceId) $('spokeDeviceId').value = s.deviceId;
  const keyNote = s.pinned && s.pinned.keyId ? ` · key ${s.pinned.keyId}` : ' · no relay key pinned';
  $('spokeWakeStatus').textContent = `Bridge: ${b.state || 'disabled'}${keyNote}${b.lastError ? ` (${b.lastError})` : ''}`;
}
async function loadSpokeWake() {
  if (!$('spokeWakeStatus')) return;
  renderSpokeWake(await askWithPayload('helmion:spoke-wake-settings', { settings: {} }));
}
if ($('spokeWakeSave')) {
  $('spokeWakeSave').addEventListener('click', async () => {
    const enabled = $('spokeWakeEnabled').checked;
    const permPromise = enabled ? requestNativeMessagingPermission() : Promise.resolve(true);
    const patch = {
      enabled,
      tenantId: $('spokeTenantId').value.trim(),
      deviceId: $('spokeDeviceId').value.trim(),
    };
    const granted = await permPromise;
    if (enabled && !granted) {
      $('spokeWakeStatus').textContent = 'Native Messaging permission was not granted.';
      return;
    }
    const relayUrl = $('scribeUrl') ? $('scribeUrl').value.trim() : '';
    const r = enabled && relayUrl
      ? await askWithPayload('helmion:spoke-wake-settings', { action: 'pin-relay-key', relayUrl, settings: patch })
      : await askWithPayload('helmion:spoke-wake-settings', { settings: patch });
    renderSpokeWake(r);
  });
  loadSpokeWake();
}
