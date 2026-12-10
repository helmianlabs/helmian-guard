// Helmian Guard browser control: the in-page half.
//
// Injected ON DEMAND (chrome.scripting.executeScript, files: [this file]) into
// the top frame of ONE tab whose host the user put on Guard's browser-control
// allowlist. It is never listed in manifest content_scripts, so it is not on
// any page until a Hands browser_* command asks for it.
//
// It defines globalThis.__helmianBrowserPage once and does nothing else on
// load. The background (background/browser-control.js) then calls exactly one
// of its functions per command.
//
// Hard rules, enforced here because this is the code that touches the page:
//   - never read or return the value of a password, hidden, one-time-code or
//     payment field (type or autocomplete), and never type into one;
//   - never read cookies, storage or anything outside the DOM text the user
//     can see;
//   - a click that looks like it posts/submits/sends is refused unless the
//     caller passed postText, and that exact text is present in the page
//     (so the approval card that showed postText showed what really posts);
//   - a click is refused unless the element's visible name contains the
//     label the caller gave (the label is what the approval card showed).
(function install(root) {
  'use strict';
  // Version 2 adds the vault sign-in helpers; an older copy left in a page by
  // a previous Guard build is replaced.
  if (root.__helmianBrowserPage && root.__helmianBrowserPage.version >= 2) return;

  var SENSITIVE_TYPES = /^(password|hidden|file)$/i;
  var SENSITIVE_AUTOCOMPLETE = /(password|one-time-code|cc-|card|csc|cvc|security-code)/i;
  var SENSITIVE_NAME = /(passw|passcode|otp\b|one.?time|2fa|totp|cvv|cvc|card.?number|security.?code|ssn)/i;
  // Words on a control that publishes, sends or commits something.
  var SUBMIT_WORDS = /\b(post|posts|tweet|reply|repost|retweet|publish|submit|send|comment|share|upload|save|confirm|go live|schedule|apply|buy|pay|place order|delete|remove|subscribe|follow|join|vote|upvote|downvote)\b/i;
  // 2-step verification prompts and captchas: Guard stops at these (never fills or submits them).
  var CHALLENGE_NAME = /(otp|one.?time|2fa|two.?factor|totp|verification.?code|verify.?code|security.?code|auth.?code|sms.?code|passcode|pin.?code)/i;
  var CAPTCHA_SELECTOR = 'iframe[src*="recaptcha"],iframe[src*="hcaptcha"],iframe[src*="challenges.cloudflare.com"],iframe[src*="arkoselabs"],iframe[src*="funcaptcha"],.g-recaptcha,.h-captcha,.cf-turnstile,[data-sitekey],#captcha,[name="captcha"]';
  var USERNAME_HINT = /(user|email|e-mail|login|identifier|phone|account|handle|session\[username)/i;
  var INTERACTIVE = 'a[href],button,input,select,textarea,summary,[role="button"],[role="link"],[role="textbox"],[role="checkbox"],[role="tab"],[role="menuitem"],[role="option"],[role="switch"],[role="combobox"],[contenteditable="true"],[contenteditable=""]';

  function norm(text) {
    return String(text == null ? '' : text).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim();
  }

  function attr(el, name) {
    try { var v = el.getAttribute(name); return v == null ? '' : String(v); } catch (e) { return ''; }
  }

  function tag(el) { return String(el && el.tagName || '').toLowerCase(); }

  /** True for any field whose content must never leave the page or be typed into. */
  function isSensitiveField(el) {
    if (!el) return false;
    var t = tag(el);
    if (t !== 'input' && t !== 'textarea' && t !== 'select' && !el.isContentEditable) return false;
    if (t === 'input' && SENSITIVE_TYPES.test(attr(el, 'type') || el.type || '')) return true;
    if (SENSITIVE_AUTOCOMPLETE.test(attr(el, 'autocomplete'))) return true;
    var ident = [attr(el, 'name'), attr(el, 'id'), attr(el, 'aria-label'), attr(el, 'placeholder')].join(' ');
    return SENSITIVE_NAME.test(ident);
  }

  function roleOf(el) {
    var r = attr(el, 'role');
    if (r) return r.toLowerCase();
    var t = tag(el);
    if (t === 'a') return 'link';
    if (t === 'button' || t === 'summary') return 'button';
    if (t === 'select') return 'combobox';
    if (t === 'textarea') return 'textbox';
    if (t === 'input') {
      var type = (attr(el, 'type') || 'text').toLowerCase();
      if (type === 'submit' || type === 'button' || type === 'reset' || type === 'image') return 'button';
      if (type === 'checkbox' || type === 'radio') return type;
      return 'textbox';
    }
    if (el.isContentEditable) return 'textbox';
    if (/^h[1-6]$/.test(t)) return 'heading';
    return t;
  }

  function visibleText(el) {
    var s = '';
    try { s = el.innerText; } catch (e) { s = ''; }
    if (!s) s = el.textContent || '';
    return norm(s);
  }

  /** Accessible-ish name: aria-label, labelledby, alt/title, value of buttons, text. Never a sensitive value. */
  function nameOf(el) {
    var n = attr(el, 'aria-label');
    if (!n) {
      var by = attr(el, 'aria-labelledby');
      if (by && el.ownerDocument && el.ownerDocument.getElementById) {
        n = by.split(/\s+/).map(function (id) { var x = el.ownerDocument.getElementById(id); return x ? visibleText(x) : ''; }).join(' ');
      }
    }
    var t = tag(el);
    if (!n && t === 'input') {
      var type = (attr(el, 'type') || '').toLowerCase();
      if (type === 'submit' || type === 'button' || type === 'reset') n = attr(el, 'value') || el.value || '';
    }
    if (!n && t === 'img') n = attr(el, 'alt');
    if (!n && (t === 'input' || t === 'textarea')) n = attr(el, 'placeholder');
    if (!n) n = visibleText(el);
    if (!n) n = attr(el, 'title');
    return norm(n).slice(0, 200);
  }

  function isVisible(el) {
    try {
      if (el.hidden) return false;
      var r = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
      if (r && r.width === 0 && r.height === 0) return false;
      var cs = root.getComputedStyle ? root.getComputedStyle(el) : null;
      if (cs && (cs.visibility === 'hidden' || cs.display === 'none')) return false;
    } catch (e) { /* treat as visible */ }
    return true;
  }

  function cssEscape(s) {
    if (root.CSS && typeof root.CSS.escape === 'function') return root.CSS.escape(s);
    return String(s).replace(/[^a-zA-Z0-9_-]/g, function (c) { return '\\' + c; });
  }

  /** A CSS selector that finds this element again (id, data-testid, or an nth-of-type path). */
  function selectorFor(el) {
    var id = attr(el, 'id');
    if (id && /^[A-Za-z][\w-]{0,80}$/.test(id)) return '#' + cssEscape(id);
    var testid = attr(el, 'data-testid');
    if (testid && testid.length < 100) return tag(el) + '[data-testid="' + testid.replace(/"/g, '\\"') + '"]';
    var parts = [];
    var cur = el;
    var depth = 0;
    while (cur && cur.nodeType === 1 && tag(cur) !== 'html' && depth < 12) {
      var t = tag(cur);
      var cid = attr(cur, 'id');
      if (cid && /^[A-Za-z][\w-]{0,80}$/.test(cid)) { parts.unshift('#' + cssEscape(cid)); break; }
      var parent = cur.parentElement;
      if (parent && parent.children) {
        var same = [];
        for (var i = 0; i < parent.children.length; i += 1) if (tag(parent.children[i]) === t) same.push(parent.children[i]);
        parts.unshift(same.length > 1 ? t + ':nth-of-type(' + (same.indexOf(cur) + 1) + ')' : t);
      } else {
        parts.unshift(t);
      }
      cur = parent;
      depth += 1;
    }
    return parts.join(' > ');
  }

  function safeValue(el) {
    if (isSensitiveField(el)) return null;
    var t = tag(el);
    if (t === 'input' || t === 'textarea') return norm(el.value).slice(0, 300);
    if (el.isContentEditable) return visibleText(el).slice(0, 300);
    return null;
  }

  function pageInfo(doc) {
    var loc = root.location || {};
    return { url: String(loc.href || ''), title: norm(doc.title).slice(0, 300) };
  }

  /** Read the page: 'text' (visible text), 'tree' (interactive elements with selectors), 'selector' (matching elements). */
  function read(opts) {
    var o = opts || {};
    var doc = root.document;
    var max = Math.max(200, Math.min(Number(o.maxChars) || 20000, 60000));
    var mode = o.mode || 'text';
    var out = pageInfo(doc);
    out.mode = mode;
    if (mode === 'text') {
      var body = doc.body;
      var text = body ? visibleText(body) : '';
      // innerText never includes input values, so password fields are already out.
      out.text = text.slice(0, max);
      out.truncated = text.length > max;
      return out;
    }
    var nodes;
    if (mode === 'selector') {
      if (!o.selector) throw new Error('selector is required for mode "selector"');
      nodes = Array.prototype.slice.call(doc.querySelectorAll(o.selector), 0, 50);
    } else if (mode === 'tree') {
      nodes = Array.prototype.slice.call(doc.querySelectorAll(INTERACTIVE + ',h1,h2,h3,[role="heading"],[role="dialog"],[role="alert"]'), 0, 600);
    } else {
      throw new Error('mode must be text, tree or selector');
    }
    var used = 0;
    var items = [];
    for (var i = 0; i < nodes.length; i += 1) {
      var el = nodes[i];
      if (mode === 'tree' && !isVisible(el)) continue;
      var item = { role: roleOf(el), name: nameOf(el), selector: selectorFor(el) };
      if (isSensitiveField(el)) item.sensitive = true;
      else {
        var v = safeValue(el);
        if (v) item.value = v;
      }
      if (mode === 'selector') item.text = visibleText(el).slice(0, 2000);
      if (el.disabled === true || attr(el, 'aria-disabled') === 'true') item.disabled = true;
      var line = JSON.stringify(item);
      if (used + line.length > max) { out.truncated = true; break; }
      used += line.length;
      items.push(item);
    }
    out.elements = items;
    out.count = items.length;
    return out;
  }

  function find(selector) {
    var doc = root.document;
    var list = doc.querySelectorAll(selector);
    if (!list || list.length === 0) return { error: 'no element matches ' + selector };
    var visible = [];
    for (var i = 0; i < list.length; i += 1) if (isVisible(list[i])) visible.push(list[i]);
    var pick = visible.length ? visible : Array.prototype.slice.call(list);
    if (pick.length > 1) return { error: pick.length + ' elements match ' + selector + '; use a more specific selector (browser_read mode "tree" lists exact selectors)' };
    return { el: pick[0] };
  }

  function wait(opts) {
    var o = opts || {};
    var timeout = Math.max(100, Math.min(Number(o.timeoutMs) || 10000, 25000));
    var start = Date.now();
    return new Promise(function (resolve) {
      (function tick() {
        var list = root.document.querySelectorAll(o.selector);
        var found = false;
        for (var i = 0; list && i < list.length; i += 1) if (isVisible(list[i])) { found = true; break; }
        if (found) { resolve({ found: true, waitedMs: Date.now() - start, count: list.length }); return; }
        if (Date.now() - start >= timeout) { resolve({ found: false, waitedMs: Date.now() - start }); return; }
        setTimeout(tick, 150);
      })();
    });
  }

  /** Does clicking this element post, send or submit something? */
  function looksLikeSubmit(el) {
    var t = tag(el);
    var type = (attr(el, 'type') || '').toLowerCase();
    if (t === 'input' && (type === 'submit' || type === 'image')) return true;
    if (t === 'button' && type === 'submit') return true;
    if (t === 'button' && !type && el.form) return true; // a button in a form defaults to submit
    var words = [nameOf(el), attr(el, 'data-testid'), attr(el, 'title')].join(' ');
    return SUBMIT_WORDS.test(words);
  }

  /** The non-empty text in each editable field (never sensitive fields, never search boxes). */
  function composedTexts() {
    var doc = root.document;
    var out = [];
    var fields = doc.querySelectorAll('textarea,input,[contenteditable="true"],[contenteditable=""],[role="textbox"]');
    for (var i = 0; i < fields.length; i += 1) {
      var f = fields[i];
      if (isSensitiveField(f)) continue;
      var t = tag(f);
      var ftype = (attr(f, 'type') || '').toLowerCase();
      if (ftype === 'search' || attr(f, 'role') === 'searchbox') continue;
      if (t === 'input' && /^(checkbox|radio|submit|button|reset|image|range|color|hidden)$/.test(ftype)) continue;
      var v = norm(t === 'input' || t === 'textarea' ? f.value : visibleText(f));
      if (v) out.push(v);
    }
    return out;
  }

  function fire(el, type, init) {
    try {
      var Ctor = /^pointer/.test(type) && typeof root.PointerEvent === 'function' ? root.PointerEvent
        : /^mouse|click/.test(type) && typeof root.MouseEvent === 'function' ? root.MouseEvent
          : root.Event;
      el.dispatchEvent(new Ctor(type, Object.assign({ bubbles: true, cancelable: true, composed: true }, init || {})));
    } catch (e) { /* best effort */ }
  }

  /** 'captcha' | '2fa' | null for what the page is asking right now. */
  function detectChallenge() {
    var doc = root.document;
    var caps = doc.querySelectorAll(CAPTCHA_SELECTOR);
    for (var i = 0; i < caps.length; i += 1) if (isVisible(caps[i])) return 'captcha';
    var inputs = doc.querySelectorAll('input');
    for (var j = 0; j < inputs.length; j += 1) {
      var el = inputs[j];
      if (!isVisible(el)) continue;
      var type = (attr(el, 'type') || 'text').toLowerCase();
      if (/^(hidden|checkbox|radio|submit|button|reset|image|file|password)$/.test(type)) continue;
      if (/one-time-code/i.test(attr(el, 'autocomplete'))) return '2fa';
      var ident = [attr(el, 'name'), attr(el, 'id'), attr(el, 'aria-label'), attr(el, 'placeholder'), attr(el, 'data-testid')].join(' ');
      if (CHALLENGE_NAME.test(ident)) return '2fa';
    }
    return null;
  }

  function usableInput(el) {
    return el && isVisible(el) && el.disabled !== true && el.readOnly !== true;
  }

  /** The visible login fields: { password: el|null, username: el|null }. */
  function loginFields() {
    var doc = root.document;
    var pw = null;
    var pws = doc.querySelectorAll('input[type="password"]');
    for (var i = 0; i < pws.length; i += 1) {
      if (usableInput(pws[i]) && !/new-password/i.test(attr(pws[i], 'autocomplete'))) { pw = pws[i]; break; }
    }
    var pwForm = pw && pw.form ? pw.form : null;
    var user = null;
    var cands = doc.querySelectorAll('input');
    for (var j = 0; j < cands.length; j += 1) {
      var el = cands[j];
      if (pwForm && el.form !== pwForm) continue; // with a password box, only its own form
      if (!usableInput(el)) continue;
      var type = (attr(el, 'type') || 'text').toLowerCase();
      if (!/^(text|email|tel)$/.test(type)) continue;
      var ac = attr(el, 'autocomplete').toLowerCase();
      if (/one-time-code|cc-|card/.test(ac)) continue;
      var ident = [attr(el, 'name'), attr(el, 'id'), attr(el, 'aria-label'), attr(el, 'placeholder'), attr(el, 'data-testid')].join(' ');
      if (CHALLENGE_NAME.test(ident)) continue;
      if (type === 'email' || /username|email/.test(ac) || USERNAME_HINT.test(ident)) { user = el; break; }
    }
    return { password: pw, username: user };
  }

  /** What the sign-in page shows; never any field value. */
  function loginForm() {
    var challenge = detectChallenge();
    var f = loginFields();
    return { hasPassword: Boolean(f.password), hasUsername: Boolean(f.username), challenge: challenge };
  }

  function setFieldValue(el, value) {
    try { if (el.scrollIntoView) el.scrollIntoView({ block: 'center' }); } catch (e) { /* ignore */ }
    if (el.focus) el.focus();
    var proto = root.HTMLInputElement && root.HTMLInputElement.prototype;
    var desc = proto && Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) desc.set.call(el, value); else el.value = value;
    fire(el, 'input', { inputType: 'insertReplacementText' });
    fire(el, 'change');
  }

  /**
   * Vault sign-in: fill the visible login form with the credential Guard just
   * fetched, never submit, and stop at a 2FA prompt or captcha. Returns only
   * which fields were filled, never their contents.
   */
  function fillLogin(cred) {
    var c = cred || {};
    var challenge = detectChallenge();
    if (challenge) return { ok: false, challenge: challenge, error: 'stopped: the page is showing a ' + (challenge === 'captcha' ? 'captcha' : '2-step verification code prompt') + '; Troy finishes it by hand. Nothing was filled.' };
    var f = loginFields();
    if (!f.password && !f.username) return { ok: false, error: 'no sign-in form is visible on this page. Nothing was filled.' };
    var filled = [];
    if (f.username && typeof c.username === 'string' && c.username) { setFieldValue(f.username, c.username); filled.push('username'); }
    if (f.password && typeof c.password === 'string' && c.password) { setFieldValue(f.password, c.password); filled.push('password'); }
    if (!filled.length) return { ok: false, error: 'the vault entry has nothing for the fields on this page. Nothing was filled.' };
    return { ok: true, filled: filled, submitted: false };
  }

  function click(opts) {
    var o = opts || {};
    var hit = find(o.selector);
    if (hit.error) return { ok: false, error: hit.error };
    var el = hit.el;
    if (el.disabled === true || attr(el, 'aria-disabled') === 'true') return { ok: false, error: 'that element is disabled' };
    var name = nameOf(el);
    var label = norm(o.label);
    if (!label) return { ok: false, error: 'label is required (the visible text of what is being clicked)' };
    if (name.toLowerCase().indexOf(label.toLowerCase()) === -1) {
      return { ok: false, error: 'refused: the element is named "' + name.slice(0, 80) + '", not "' + label.slice(0, 80) + '" as approved; nothing was clicked' };
    }
    var submit = looksLikeSubmit(el);
    if (submit) {
      var ch = detectChallenge();
      if (ch) return { ok: false, challenge: ch, error: 'stopped: the page is showing a ' + (ch === 'captcha' ? 'captcha' : '2-step verification code prompt') + '. Guard never submits those; Troy finishes it by hand. Nothing was clicked.' };
      var postText = norm(o.postText);
      if (!postText) {
        return { ok: false, needsPostText: true, error: 'refused: "' + name.slice(0, 80) + '" looks like it posts, sends or submits. Call browser_click again with postText set to the exact text that will be posted (or a short description if nothing is typed), so the approval card shows it. Nothing was clicked.' };
      }
      // If anything is written in the page's text fields, one of them must be
      // exactly the approved postText: otherwise this click would post words Troy never saw.
      // With every field empty (Like, Follow, a bare Submit) postText is the
      // description the card showed, and there is nothing else it could post.
      var written = composedTexts();
      var want = postText.toLowerCase();
      var matches = written.some(function (v) { return v.toLowerCase() === want; });
      if (written.length && !matches) {
        return { ok: false, error: 'refused: the text in the page right now is not the approved postText, so this click would post something Troy did not see. Nothing was clicked.' };
      }
    }
    try { if (el.scrollIntoView) el.scrollIntoView({ block: 'center', inline: 'center' }); } catch (e) { /* ignore */ }
    try { if (el.focus) el.focus(); } catch (e) { /* ignore */ }
    fire(el, 'pointerdown');
    fire(el, 'mousedown');
    fire(el, 'pointerup');
    fire(el, 'mouseup');
    if (typeof el.click === 'function') el.click(); else fire(el, 'click');
    return { ok: true, clicked: { role: roleOf(el), name: name, selector: o.selector }, submitted: submit };
  }

  function type(opts) {
    var o = opts || {};
    var hit = find(o.selector);
    if (hit.error) return { ok: false, error: hit.error };
    var el = hit.el;
    if (isSensitiveField(el)) return { ok: false, error: 'refused: that is a password, code or payment field; Guard never types into those' };
    var t = tag(el);
    var editable = t === 'textarea' || el.isContentEditable || attr(el, 'role') === 'textbox'
      || (t === 'input' && !/^(checkbox|radio|submit|button|reset|image|range|color)$/i.test(attr(el, 'type') || 'text'));
    if (!editable) return { ok: false, error: 'that element is not a text field' };
    if (el.disabled === true || el.readOnly === true) return { ok: false, error: 'that field is disabled or read-only' };
    var text = String(o.text == null ? '' : o.text);
    var doc = el.ownerDocument || root.document;
    try { if (el.scrollIntoView) el.scrollIntoView({ block: 'center' }); } catch (e) { /* ignore */ }
    if (el.focus) el.focus();
    if (o.clear) {
      if (t === 'input' || t === 'textarea') { if (el.select) el.select(); }
      else if (doc.execCommand) doc.execCommand('selectAll', false);
      if (doc.execCommand) doc.execCommand('delete', false);
    }
    // insertText goes through the editor's own input pipeline (React, Draft.js,
    // ProseMirror, Lexical, Quill all accept it); a plain value set is the fallback.
    var done = false;
    try { done = typeof doc.execCommand === 'function' && doc.execCommand('insertText', false, text); } catch (e) { done = false; }
    if (!done) {
      if (t === 'input' || t === 'textarea') {
        var proto = t === 'input' ? root.HTMLInputElement && root.HTMLInputElement.prototype : root.HTMLTextAreaElement && root.HTMLTextAreaElement.prototype;
        var desc = proto && Object.getOwnPropertyDescriptor(proto, 'value');
        var next = (o.clear ? '' : String(el.value || '')) + text;
        if (desc && desc.set) desc.set.call(el, next); else el.value = next;
      } else {
        el.textContent = (o.clear ? '' : el.textContent || '') + text;
      }
      fire(el, 'input', { inputType: 'insertText', data: text });
      fire(el, 'change');
    }
    var submitted = false;
    if (o.submit === true) {
      // Optional (default off): press Enter on the field, then submit the form it is in.
      var Keyboard = typeof root.KeyboardEvent === 'function' ? root.KeyboardEvent : root.Event;
      ['keydown', 'keypress', 'keyup'].forEach(function (kind) {
        try {
          el.dispatchEvent(new Keyboard(kind, { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true, composed: true }));
        } catch (e) { /* best effort */ }
      });
      var form = el.form || (typeof el.closest === 'function' ? el.closest('form') : null);
      if (form && typeof form.requestSubmit === 'function') {
        try { form.requestSubmit(); submitted = true; } catch (e) { submitted = false; }
      }
    }
    return { ok: true, typed: text.length, field: { role: roleOf(el), name: nameOf(el), selector: o.selector }, ...(o.submit === true ? { pressedEnter: true, submitted: submitted } : {}) };
  }

  root.__helmianBrowserPage = {
    version: 2,
    read: read,
    wait: wait,
    click: click,
    type: type,
    loginForm: loginForm,
    fillLogin: fillLogin,
    detectChallenge: detectChallenge,
    // exported for tests
    isSensitiveField: isSensitiveField,
    looksLikeSubmit: looksLikeSubmit,
    nameOf: nameOf,
    selectorFor: selectorFor,
  };
})(typeof globalThis !== 'undefined' ? globalThis : window);
