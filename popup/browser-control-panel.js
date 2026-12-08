// Popup panel for Guard browser control (the Hands browser_* tools).
// Classic script, loaded after popup.js. It only changes settings through the
// worker (helmion:browser-control-settings, popup-only) and asks Chrome for
// permissions at the moment the user clicks, which Chrome requires.
(function browserControlPanel() {
  'use strict';
  var enabledBox = document.getElementById('bcEnabled');
  var hostInput = document.getElementById('bcHost');
  var addBtn = document.getElementById('bcAdd');
  var list = document.getElementById('bcHosts');
  var statusEl = document.getElementById('bcStatus');
  var bulkInput = document.getElementById('bcBulk');
  var bulkBtn = document.getElementById('bcBulkAdd');
  var presetBtn = document.getElementById('bcPresetAI');
  var vaultBox = document.getElementById('bcVaultFill');
  // Keep in step with AI_SITE_PRESET in background/browser-control.js (a test checks).
  var AI_SITES = ['claude.ai', 'chatgpt.com', 'gemini.google.com', 'grok.com', 'chat.mistral.ai'];
  if (!enabledBox || !addBtn || !list) return;

  function send(settings) {
    return new Promise(function (resolve) {
      try {
        chrome.runtime.sendMessage({ type: 'helmion:browser-control-settings', settings: settings || {} }, function (res) {
          void chrome.runtime.lastError;
          resolve(res || { ok: false, error: 'no answer from Guard' });
        });
      } catch (e) { resolve({ ok: false, error: e.message }); }
    });
  }

  function request(perms) {
    return new Promise(function (resolve) {
      try {
        chrome.permissions.request(perms, function (granted) { void chrome.runtime.lastError; resolve(Boolean(granted)); });
      } catch (e) { resolve(false); }
    });
  }

  function cleanHost(raw) {
    var s = String(raw || '').trim().toLowerCase();
    if (!s) return null;
    if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = 'https://' + s;
    try { var h = new URL(s).hostname.replace(/\.$/, ''); return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(h) ? h : null; } catch (e) { return null; }
  }

  function originsFor(host) { return ['https://' + host + '/*', 'https://*.' + host + '/*']; }

  /** Same checks as the single add, for a pasted list. */
  function parseList(text) {
    var parts = String(text || '').split(/[\s,;]+/).filter(Boolean);
    var hosts = [];
    var invalid = [];
    parts.forEach(function (p) {
      var h = cleanHost(p);
      if (!h || /^\d+(\.\d+){3}$/.test(h)) { invalid.push(p); return; }
      if (hosts.indexOf(h) === -1) hosts.push(h);
    });
    return { hosts: hosts, invalid: invalid };
  }

  function addMany(hosts, after) {
    var origins = [];
    hosts.forEach(function (h) { origins = origins.concat(originsFor(h)); });
    // One Chrome prompt for the whole list (it must happen inside this click).
    request({ origins: origins, permissions: ['scripting'] }).then(function (ok) {
      if (!ok) { statusEl.textContent = 'Chrome did not grant access to those sites; none were added.'; return; }
      send({ addHosts: hosts }).then(function (r) { render(r); if (r && r.ok && after) after(); });
    });
  }

  function render(res) {
    if (!res || !res.ok) { statusEl.textContent = (res && res.error) || 'Could not read browser control settings.'; return; }
    var s = res.settings || { enabled: false, hosts: {} };
    enabledBox.checked = s.enabled === true;
    if (vaultBox) vaultBox.checked = s.vaultFill === true;
    list.textContent = '';
    var hosts = Object.keys(s.hosts || {}).sort();
    hosts.forEach(function (host) {
      var li = document.createElement('li');
      var label = document.createElement('label');
      var box = document.createElement('input');
      box.type = 'checkbox';
      box.checked = s.hosts[host].enabled === true;
      box.addEventListener('change', function () {
        var want = box.checked;
        var go = want ? request({ origins: originsFor(host) }) : Promise.resolve(true);
        go.then(function (ok) {
          if (!ok) { box.checked = false; statusEl.textContent = 'Chrome did not grant access to ' + host + '.'; return null; }
          return send({ toggleHost: { host: host, enabled: want } }).then(render);
        });
      });
      label.appendChild(box);
      label.appendChild(document.createTextNode(' ' + host));
      var remove = document.createElement('button');
      remove.type = 'button';
      remove.textContent = 'Remove';
      remove.addEventListener('click', function () {
        send({ removeHost: host }).then(function (r) {
          try { chrome.permissions.remove({ origins: originsFor(host) }, function () { void chrome.runtime.lastError; }); } catch (e) { /* ignore */ }
          render(r);
        });
      });
      li.appendChild(label);
      li.appendChild(document.createTextNode(' '));
      li.appendChild(remove);
      list.appendChild(li);
    });
    var b = res.bridge || {};
    var sb = res.scribeBridge || {};
    function bridgeLabel(name, bridge) {
      if (bridge.connected) return name + ': connected.';
      if (bridge.state === 'permission-missing') return name + ': native messaging permission missing.';
      return name + ': waiting for its PC spoke' + (bridge.lastError ? ' (' + bridge.lastError + ')' : '') + '.';
    }
    var state = !s.enabled ? 'Off.'
      : bridgeLabel('Helmian Hands', b) + ' ' + bridgeLabel('Scribe Hands', sb);
    statusEl.textContent = state + (s.enabled ? ' ' + (hosts.length ? hosts.filter(function (h) { return s.hosts[h].enabled; }).length + ' site(s) allowed.' : 'No sites allowed yet.') + (s.vaultFill ? ' Vault sign-in is on.' : '') : '');
  }

  enabledBox.addEventListener('change', function () {
    if (!enabledBox.checked) { send({ enabled: false }).then(render); return; }
    request({ permissions: ['nativeMessaging', 'scripting'] }).then(function (ok) {
      if (!ok) { enabledBox.checked = false; statusEl.textContent = 'Browser control needs the native messaging and scripting permissions; Chrome did not grant them.'; return; }
      send({ enabled: true }).then(render);
    });
  });

  addBtn.addEventListener('click', function () {
    var host = cleanHost(hostInput.value);
    if (!host) { statusEl.textContent = 'Type a website address, for example x.com.'; return; }
    request({ origins: originsFor(host), permissions: ['scripting'] }).then(function (ok) {
      if (!ok) { statusEl.textContent = 'Chrome did not grant access to ' + host + '; it was not added.'; return; }
      hostInput.value = '';
      send({ addHost: host }).then(render);
    });
  });

  if (bulkBtn && bulkInput) {
    bulkBtn.addEventListener('click', function () {
      var parsed = parseList(bulkInput.value);
      if (parsed.invalid.length) { statusEl.textContent = 'Not website addresses: ' + parsed.invalid.slice(0, 5).join(', ') + '. Fix or remove them; nothing was added.'; return; }
      if (!parsed.hosts.length) { statusEl.textContent = 'Type or paste some sites first, for example x.com, linkedin.com.'; return; }
      addMany(parsed.hosts, function () { bulkInput.value = ''; });
    });
  }

  if (presetBtn) presetBtn.addEventListener('click', function () { addMany(AI_SITES.slice()); });

  if (vaultBox) {
    vaultBox.addEventListener('change', function () {
      send({ vaultFill: vaultBox.checked === true }).then(render);
    });
  }

  send({}).then(render);
})();
