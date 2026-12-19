// The approvals window: unified surface for PC approvals (Executive Guard)
// and Scribe approvals (scribe.dairyforge.com).
//
// Plain script, no bundler, no dependency, everything written with
// textContent, never raw HTML.

const $ = (id) => document.getElementById(id);

function ask(type, payload) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage({ type, ...(payload || {}) }, (response) => {
        void chrome.runtime.lastError;
        resolve(response || { ok: false, error: 'the background worker did not answer' });
      });
    } catch (error) {
      resolve({ ok: false, error: error.message });
    }
  });
}

function expiresInText(expiresAt, now) {
  if (!expiresAt) return '';
  const ms = Date.parse(expiresAt) - now;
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

function isExpired(item, now) {
  if (!item || !item.expiresAt) return false;
  const ms = Date.parse(item.expiresAt) - now;
  return !Number.isNaN(ms) && ms <= 0;
}

function askedText(createdAt) {
  if (!createdAt) return '';
  const d = new Date(createdAt);
  if (Number.isNaN(d.getTime())) return '';
  return `Asked ${d.toLocaleString()}`;
}

function listTimeText(updatedAt) {
  if (!updatedAt) return '';
  const d = new Date(updatedAt);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString();
}

let currentView = null;
let confirmingId = null;
let outcomeLine = '';
const liveRows = new Map(); // id -> { item, countdownEl, actionsEl }

function paintRowActions(item) {
  const row = liveRows.get(item.id);
  if (!row) return;
  const actions = row.actionsEl;
  actions.textContent = '';

  if (isExpired(item, Date.now())) {
    const note = document.createElement('span');
    note.className = 'muted';
    note.textContent = 'This request has expired.';
    actions.appendChild(note);
    return;
  }

  if (confirmingId === item.id) {
    const box = document.createElement('div');
    box.className = 'approve-confirm';
    const line = document.createElement('div');
    line.textContent = `You are about to approve "${item.summary || 'Action'}". This is recorded with your name.`;
    box.appendChild(line);
    const taps = document.createElement('div');
    taps.className = 'actions';
    const confirm = document.createElement('button');
    confirm.type = 'button';
    confirm.textContent = 'Confirm approve';
    confirm.addEventListener('click', () => decideFromWindow(item.id, 'approve', [confirm, cancel]));
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', () => { confirmingId = null; paintRowActions(item); });
    taps.appendChild(confirm);
    taps.appendChild(cancel);
    box.appendChild(taps);
    actions.appendChild(box);
    return;
  }

  const approve = document.createElement('button');
  approve.type = 'button';
  approve.textContent = 'Approve';
  approve.addEventListener('click', () => { confirmingId = item.id; paintRowActions(item); });
  const deny = document.createElement('button');
  deny.type = 'button';
  deny.textContent = 'Deny';
  deny.addEventListener('click', () => decideFromWindow(item.id, 'deny', [approve, deny]));
  actions.appendChild(approve);
  actions.appendChild(deny);
}

function windowRow(item) {
  const li = document.createElement('li');
  li.className = 'alert approval-row';

  const sum = document.createElement('div');
  sum.className = 'approval-sum';
  sum.textContent = item.summary || 'Action';
  li.appendChild(sum);

  const who = [];
  if (item.tool) who.push(item.tool);
  if (item.site) who.push(item.site);
  if (who.length) {
    const meta = document.createElement('div');
    meta.className = 'matched';
    meta.textContent = who.join(' · ');
    li.appendChild(meta);
  }

  if (item.reason) {
    const reason = document.createElement('div');
    reason.className = 'ctx';
    reason.textContent = item.reason;
    li.appendChild(reason);
  }

  const asked = askedText(item.createdAt);
  if (asked) {
    const meta = document.createElement('div');
    meta.className = 'matched';
    meta.textContent = asked;
    li.appendChild(meta);
  }

  const countdown = document.createElement('div');
  countdown.className = 'matched countdown';
  li.appendChild(countdown);

  const actions = document.createElement('div');
  actions.className = 'actions';
  li.appendChild(actions);

  liveRows.set(item.id, { item, countdownEl: countdown, actionsEl: actions });
  paintRowActions(item);
  return li;
}

function renderWindow(r) {
  const status = $('windowStatus');
  const banner = $('windowBanner');
  const list = $('windowList');
  const count = $('windowCount');
  const updated = $('windowUpdated');
  list.textContent = '';
  liveRows.clear();

  if (!r || (!r.ok && !r.view)) {
    $('windowSignInBtn').hidden = true;
    banner.hidden = true;
    banner.textContent = '';
    count.textContent = '';
    updated.textContent = '';
    status.textContent = (r && r.error) || 'PC approvals could not be loaded.';
    currentView = null;
    return;
  }

  const view = r.view || {};
  currentView = view;
  const items = view.items || [];
  const when = listTimeText(view.updatedAt);

  count.textContent = view.state === 'signed-out' || view.state === 'not-owner'
    ? ''
    : items.length === 0
      ? 'Nothing waiting for your decision'
      : `${view.count} waiting for your decision`;
  updated.textContent = when ? `Last updated ${when}.` : '';

  if (view.stale) {
    banner.hidden = false;
    const staleLine = when ? `Showing the last list from ${when}.` : 'Showing the last list.';
    banner.textContent = view.lastError ? `${staleLine} ${view.lastError}` : `${staleLine} Guard has not answered since.`;
  } else {
    banner.hidden = true;
    banner.textContent = '';
  }

  $('windowSignInBtn').hidden = view.state !== 'signed-out';
  if (view.state !== 'signed-out') {
    for (const item of items) list.appendChild(windowRow(item));
  }

  if (r.error) { status.textContent = r.error; tickCountdowns(); return; }
  if (outcomeLine) { status.textContent = outcomeLine; tickCountdowns(); return; }
  if (view.state === 'signed-out') {
    status.textContent = view.lastError || 'Please sign in to Helmian.';
  } else if (view.state === 'not-owner') {
    status.textContent = view.lastError || "PC actions are approved by the PC owner's account.";
  } else if (view.state === 'unavailable') {
    status.textContent = '';
  } else if (items.length === 0) {
    status.textContent = 'Nothing is waiting for a decision.';
  } else {
    status.textContent = '';
  }
  tickCountdowns();
}

async function decideFromWindow(id, verdict, buttons) {
  for (const b of buttons || []) b.disabled = true;
  confirmingId = null;
  const r = await ask('helmion:pc-approvals-decide', { id, verdict });
  outcomeLine = r && r.ok
    ? (verdict === 'approve' ? 'Approved. The AI can run it once.' : 'Denied. Nothing ran.')
    : '';
  renderWindow(r);
}

// ─── Scribe approvals in the same window ───────────────────────────────────
function scribeWindowRow(item) {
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
  approve.addEventListener('click', () => decideScribeFromWindow(item.id, 'approve', buttons));
  if (always) always.addEventListener('click', () => decideScribeFromWindow(item.id, 'always-allow', buttons));
  deny.addEventListener('click', () => decideScribeFromWindow(item.id, 'deny', buttons));
  actions.appendChild(approve);
  if (always) actions.appendChild(always);
  actions.appendChild(deny);
  li.appendChild(actions);
  return li;
}

function renderScribeWindow(r) {
  const section = $('scribeWindowSection');
  const signInBox = $('scribeWindowSignIn');
  const status = $('scribeWindowStatus');
  const list = $('scribeWindowList');
  if (!section || !status || !list) return;
  list.textContent = '';

  if (!r || (!r.ok && !r.view)) {
    if (signInBox) signInBox.hidden = false;
    status.textContent = (r && r.error) || 'Scribe approvals could not be loaded.';
    return;
  }
  const view = r.view || {};
  if (view.session !== 'in') {
    if (signInBox) signInBox.hidden = false;
    status.textContent = view.lastError || 'Sign in with your Scribe passphrase to see waiting Scribe actions.';
    return;
  }
  if (signInBox) signInBox.hidden = true;
  for (const item of view.items || []) list.appendChild(scribeWindowRow(item));
  if (r.error) status.textContent = r.error;
  else if (view.state === 'unavailable') status.textContent = view.lastError || 'Scribe approvals are unavailable right now.';
  else if (view.flash) status.textContent = view.flash;
  else if ((view.items || []).length === 0) status.textContent = 'Nothing is waiting for a Scribe decision.';
  else status.textContent = `${view.count} Scribe approval(s) waiting for your decision.`;
}

async function decideScribeFromWindow(id, verdict, buttons) {
  for (const b of buttons || []) b.disabled = true;
  const r = await ask('helmion:scribe-approvals-decide', { id, verdict });
  renderScribeWindow(r);
}

async function refreshScribeWindow(force) {
  if (!$('scribeWindowSection')) return;
  renderScribeWindow(await ask('helmion:scribe-approvals-view', { options: { force: force === true } }));
}

if ($('scribeWindowSignInBtn')) {
  $('scribeWindowSignInBtn').addEventListener('click', async () => {
    const field = $('scribeWindowPassphrase');
    const passphrase = field ? field.value : '';
    if (!passphrase) { $('scribeWindowStatus').textContent = 'Type your Scribe passphrase first.'; return; }
    if (field) field.value = '';
    $('scribeWindowStatus').textContent = 'Signing in…';
    renderScribeWindow(await ask('helmion:scribe-approvals-signin', { passphrase }));
  });
}
if ($('scribeWindowPassphrase')) {
  $('scribeWindowPassphrase').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && $('scribeWindowSignInBtn')) $('scribeWindowSignInBtn').click();
  });
}

async function refreshWindow(force) {
  outcomeLine = '';
  renderWindow(await ask('helmion:pc-approvals-view', { options: { force: force === true } }));
  refreshScribeWindow(force);
}

function tickCountdowns() {
  const now = Date.now();
  for (const row of liveRows.values()) {
    const { item, countdownEl } = row;
    if (!item.expiresAt) { countdownEl.textContent = ''; continue; }
    if (isExpired(item, now)) {
      if (countdownEl.textContent !== 'Expired') {
        countdownEl.textContent = 'Expired';
        if (confirmingId === item.id) confirmingId = null;
        paintRowActions(item);
      }
    } else {
      countdownEl.textContent = expiresInText(item.expiresAt, now);
    }
  }
}

$('windowSignInBtn').addEventListener('click', () => {
  try {
    chrome.tabs.create({ url: 'https://helmian.cloud/app#approvals' });
  } catch { /* the status line above already says what to do */ }
});

setInterval(tickCountdowns, 1000);
setInterval(() => { refreshWindow(false); }, 30000);
refreshWindow(true);
