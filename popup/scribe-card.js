/* Compact floating Scribe approval card (380x340).
 * Shows the first waiting Scribe approval with Approve, Always approve,
 * and Deny. Advances to the next waiting item after each decision and
 * auto-closes once nothing is waiting.
 */

const $ = (id) => document.getElementById(id);

let currentItem = null;
let deciding = false;

function ask(type, payload = {}) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage({ type, ...payload }, (answer) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message || 'Guard could not be reached.' });
          return;
        }
        resolve(answer || { ok: false, error: 'No response from Guard.' });
      });
    } catch (error) {
      resolve({ ok: false, error: error && error.message ? error.message : String(error) });
    }
  });
}

function setButtonsDisabled(disabled) {
  for (const id of ['cardApproveBtn', 'cardAlwaysBtn', 'cardDenyBtn']) {
    const btn = $(id);
    if (btn) btn.disabled = disabled;
  }
}

function renderCard(r) {
  const countEl = $('cardCount');
  const sumEl = $('cardSummary');
  const metaEl = $('cardMeta');
  const statusEl = $('cardStatus');
  const alwaysBtn = $('cardAlwaysBtn');

  statusEl.className = 'card-status';

  if (!r || (!r.ok && !r.view)) {
    currentItem = null;
    setButtonsDisabled(true);
    sumEl.textContent = 'Scribe approvals could not be loaded.';
    metaEl.textContent = '';
    statusEl.className = 'card-status error';
    statusEl.textContent = (r && r.error) || 'Please try again.';
    return;
  }

  const view = r.view || {};
  if (view.session !== 'in') {
    currentItem = null;
    setButtonsDisabled(true);
    sumEl.textContent = 'Scribe approvals session signed out.';
    metaEl.textContent = 'Open the Helmian Guard toolbar popup to sign in to Scribe approvals.';
    statusEl.className = 'card-status error';
    statusEl.textContent = view.lastError || '';
    return;
  }

  const items = Array.isArray(view.items) ? view.items : [];
  if (items.length === 0) {
    currentItem = null;
    setButtonsDisabled(true);
    try { window.close(); } catch { /* ignore */ }
    return;
  }

  currentItem = items[0];
  countEl.hidden = false;
  countEl.textContent = items.length > 1 ? `1 of ${items.length}` : '1 waiting';
  sumEl.textContent = currentItem.summary || 'Scribe action waiting for approval';
  metaEl.textContent = currentItem.meta || '';

  if (alwaysBtn) {
    alwaysBtn.hidden = currentItem.canAlwaysAllow === false;
  }

  if (r.error) {
    statusEl.className = 'card-status error';
    statusEl.textContent = r.error;
  } else if (view.flash) {
    statusEl.textContent = view.flash;
  } else {
    statusEl.textContent = '';
  }

  setButtonsDisabled(false);
}

async function decide(verdict) {
  if (!currentItem || deciding) return;
  deciding = true;
  setButtonsDisabled(true);
  const statusEl = $('cardStatus');
  statusEl.className = 'card-status';
  statusEl.textContent = verdict === 'always-allow'
    ? 'Saving Always approve…'
    : verdict === 'approve'
      ? 'Approving…'
      : 'Denying…';

  const r = await ask('helmion:scribe-approvals-decide', { id: currentItem.id, verdict });
  deciding = false;
  renderCard(r);
}

async function refresh(force) {
  if (deciding) return;
  const r = await ask('helmion:scribe-approvals-view', { options: { force: force === true } });
  renderCard(r);
}

$('cardApproveBtn').addEventListener('click', () => decide('approve'));
$('cardAlwaysBtn').addEventListener('click', () => decide('always-allow'));
$('cardDenyBtn').addEventListener('click', () => decide('deny'));

if (chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((message) => {
    if (message && message.type === 'helmion:scribe-card-refresh') {
      refresh(false);
    }
  });
}

setInterval(() => { refresh(false); }, 10000);
refresh(false);
