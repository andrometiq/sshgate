'use strict';

// All requests are same-origin and every server-supplied value is rendered via
// textContent. The approval surface has no external dependencies.
function gotoLogin() {
  if (!location.pathname.endsWith('/login.html')) location.href = 'login.html';
}

async function api(method, path, body, options) {
  const opts = {
    method,
    credentials: 'same-origin',
    headers: {Accept: 'application/json'},
  };
  if (body !== undefined && body !== null) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const response = await fetch(path, opts);
  const raw = await response.text();
  let data = null;
  if (raw) {
    try { data = JSON.parse(raw); } catch (_) { data = null; }
  }
  if (response.status === 401 && !(options && options.keep401)) gotoLogin();
  return {ok: response.ok, status: response.status, data};
}

const apiGet = (path, options) => api('GET', path, null, options);
const apiPost = (path, body, options) => api('POST', path, body, options);

function setStatus(message, kind) {
  const status = document.getElementById('status');
  if (!status) return;
  status.textContent = message || '';
  status.className = 'status' + (kind ? ' ' + kind : '');
}

function b64urlToBuf(value) {
  const pad = '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob((value + pad).replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function bufToB64url(value) {
  const bytes = new Uint8Array(value);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// Escape controls and all non-ASCII code points. This makes bidi controls,
// zero-width characters and homoglyphs visible while preserving the exact
// code point in the displayed representation.
function neutralize(value) {
  let output = '';
  for (const character of String(value)) {
	if (character === '\\') {
	  output += '\\\\';
	  continue;
	}
    const cp = character.codePointAt(0);
    if (cp < 0x20 || cp === 0x7f || cp > 0x7e) {
      output += '\\u{' + cp.toString(16).padStart(2, '0') + '}';
    } else {
      output += character;
    }
  }
  return output;
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (key === 'text') node.textContent = value;
    else if (key === 'class') node.className = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child == null) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function fmtTime(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? neutralize(value) : date.toLocaleString();
}

function fact(label, value) {
  const node = el('span');
  node.appendChild(el('span', {class: 'k', text: label + ': '}));
  node.appendChild(document.createTextNode(neutralize(value)));
  return node;
}

// A signature without a pickup window is a v1 envelope, which names no account.
// The review's own headlines carry this line for commands that are always v1.
const NO_ACCOUNT_TEXT = 'Not bound to one account: the signature is valid for every account of this server that trusts this signer.';

function renderCommand(command, options) {
  const block = el('section', {class: 'cmd' + (options && options.prominent ? ' prominent' : '')});
  if (command.redacted) block.appendChild(el('strong', {text: command.redacted_label}));
  block.appendChild(el('div', {class: 'label', text: 'command'}));
  block.appendChild(el('div', {class: 'text', text: neutralize(command.cmd || '')}));
  block.appendChild(el('div', {class: 'label', text: 'sha-256'}));
  block.appendChild(el('div', {class: 'sha', text: neutralize(command.sha256 || '—')}));
  const facts = el('div', {class: 'facts'});
  facts.appendChild(fact('server', command.server || '—'));
  facts.appendChild(fact('host-key fp', command.host_key_fp || '(none)'));
  const ttl = command.ttl_seconds == null ? '?' : command.ttl_seconds;
  facts.appendChild(fact('validity', 'signature valid ' + ttl + 's after approval'));
  block.appendChild(facts);
  block.appendChild(el('div', {text: NO_ACCOUNT_TEXT}));
  return block;
}

function renderTally(tally, showVoters) {
  const wrapper = el('div');
  if (!tally) {
    wrapper.appendChild(el('p', {class: 'tally', text: 'Tally unavailable.'}));
    return wrapper;
  }
  const line = el('p', {class: 'tally'});
  line.appendChild(el('span', {
    class: 'count',
    text: String(tally.approvals || 0) + ' of ' + String(tally.required || 0),
  }));
  line.appendChild(document.createTextNode(' approvals'));
  if (tally.denials) line.appendChild(document.createTextNode(' · ' + tally.denials + ' deny'));
  wrapper.appendChild(line);

  if (showVoters && Array.isArray(tally.voters) && tally.voters.length) {
    const voters = el('ul', {class: 'voters'});
    for (const vote of tally.voters) {
      voters.appendChild(el('li', {
        text: neutralize(vote.operator) + ' — ' + neutralize(vote.decision) +
          ' (' + neutralize(vote.authn_method) + ') · ' + fmtTime(vote.ts),
      }));
    }
    wrapper.appendChild(voters);
  }
  return wrapper;
}

// passkeyPrompt waits for the browser's passkey prompt. The browser's own words
// for a closed prompt say nothing to the person, and it doesn't tell why.
async function passkeyPrompt(prompt) {
  try {
    return await prompt;
  } catch (error) {
    const texts = {
      NotAllowedError: 'No passkey was used: the prompt was closed or ran out of time, or this device has no passkey for this account',
      InvalidStateError: 'This device already has a passkey for this account',
      SecurityError: 'Passkeys work only at the signer\'s own address: check the address bar',
    };
    throw (error && texts[error.name] ? new Error(texts[error.name]) : error);
  }
}

async function webauthnAssert(source) {
  const publicKey = {
    challenge: b64urlToBuf(source.challenge),
    rpId: source.rpId,
    timeout: source.timeout,
    userVerification: source.userVerification,
  };
  if (Array.isArray(source.allowCredentials)) {
    publicKey.allowCredentials = source.allowCredentials.map((credential) => ({
      type: credential.type,
      id: b64urlToBuf(credential.id),
      transports: credential.transports,
    }));
  }
  const assertion = await passkeyPrompt(navigator.credentials.get({publicKey}));
  return {
    id: assertion.id,
    rawId: bufToB64url(assertion.rawId),
    type: assertion.type,
    response: {
      clientDataJSON: bufToB64url(assertion.response.clientDataJSON),
      authenticatorData: bufToB64url(assertion.response.authenticatorData),
      signature: bufToB64url(assertion.response.signature),
      userHandle: assertion.response.userHandle ? bufToB64url(assertion.response.userHandle) : null,
    },
    clientExtensionResults: assertion.getClientExtensionResults(),
  };
}

async function webauthnLogin(username) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('this browser does not support passkeys');
  }
  const begin = await apiPost('/auth/webauthn/login/begin', {username}, {keep401: true});
  if (begin.status === 401) throw new Error('No passkey sign-in for this name');
  if (!begin.ok || !begin.data || !begin.data.options) {
    throw new Error((begin.data && begin.data.error) || 'could not start passkey sign-in');
  }
  const credential = await webauthnAssert(begin.data.options.publicKey);
  const finish = await apiPost('/auth/webauthn/login/finish', {
    username,
    challenge_id: begin.data.challenge_id,
    response: credential,
  }, {keep401: true});
  if (finish.status === 401) throw new Error('The signer did not accept this passkey');
  if (!finish.ok) throw new Error((finish.data && finish.data.error) || 'passkey sign-in failed');
}

async function webauthnStepUp() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('this browser does not support passkeys');
  }
  const begin = await apiPost('/auth/webauthn/stepup/begin', {}, {keep401: true});
  if (begin.status === 401) {
    gotoLogin();
    throw new Error('session expired');
  }
  if (!begin.ok || !begin.data || !begin.data.options) {
    throw new Error((begin.data && begin.data.error) || 'could not start passkey verification');
  }
  const credential = await webauthnAssert(begin.data.options.publicKey);
  return {challenge_id: begin.data.challenge_id, response: credential};
}

async function webauthnRegister(stepUpPayload) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('this browser does not support passkeys');
  }
  const begin = await apiPost('/auth/webauthn/register/begin', stepUpPayload || {}, {keep401: true});
  if (begin.status === 401 && begin.data && begin.data.error === 'factor step-up required') {
    const err = new Error('factor step-up required');
    err.stepUpRequired = true;
    throw err;
  }
  if (begin.status === 401) {
    gotoLogin();
    throw new Error('session expired');
  }
  if (!begin.ok || !begin.data || !begin.data.options) {
    throw new Error((begin.data && begin.data.error) || 'could not start passkey registration');
  }
  const source = begin.data.options.publicKey;
  const publicKey = {
    challenge: b64urlToBuf(source.challenge),
    rp: source.rp,
    user: {
      id: b64urlToBuf(source.user.id),
      name: source.user.name,
      displayName: source.user.displayName,
    },
    pubKeyCredParams: source.pubKeyCredParams,
    timeout: source.timeout,
    authenticatorSelection: source.authenticatorSelection,
    attestation: source.attestation,
  };
  if (Array.isArray(source.excludeCredentials)) {
    publicKey.excludeCredentials = source.excludeCredentials.map((credential) => ({
      type: credential.type,
      id: b64urlToBuf(credential.id),
      transports: credential.transports,
    }));
  }
  const created = await passkeyPrompt(navigator.credentials.create({publicKey}));
  const credential = {
    id: created.id,
    rawId: bufToB64url(created.rawId),
    type: created.type,
    response: {
      clientDataJSON: bufToB64url(created.response.clientDataJSON),
      attestationObject: bufToB64url(created.response.attestationObject),
    },
    clientExtensionResults: created.getClientExtensionResults(),
  };
  const finish = await apiPost('/auth/webauthn/register/finish', {
    challenge_id: begin.data.challenge_id,
    response: credential,
  }, {keep401: true});
  if (finish.status === 401 && (!finish.data || finish.data.error === 'unauthorized')) {
    gotoLogin();
    throw new Error('session expired');
  }
  if (!finish.ok) throw new Error((finish.data && finish.data.error) || 'passkey registration failed');
  return finish.data;
}

async function logout() {
  await apiPost('/auth/logout', {});
  location.href = 'login.html';
}

// v0.4 execution validity-cap presets (seconds) and gate clock skew (seconds).
const VALIDITY_CAP_PRESETS_EXEC = [15, 30, 60, 120];
const GATE_SKEW_SECONDS = 30;
const V2_STEP_TTL_RE = /^Command \d+\/\d+ \[[^\]]+\] ttl=(\d+)s sha256=[0-9a-fA-F]+$/;
const V2_TRANSFER_TTL_RE = /^Signed (?:SEND|RECV) leg sha256=[0-9a-fA-F]+ ttl=(\d+)s \(signer-built\)$/;

function v2SignedTTLs(row) {
  const ttls = [];
  const items = row && row.review && Array.isArray(row.review.items) ? row.review.items : [];
  for (const item of items) {
    if (item && typeof item.heading === 'string') {
      const match = V2_STEP_TTL_RE.exec(item.heading);
      if (match) {
        const seconds = Number(match[1]);
        if (Number.isInteger(seconds) && seconds > 0) ttls.push(seconds);
      }
    }
    if (item && Array.isArray(item.notes)) {
      for (const note of item.notes) {
        if (typeof note !== 'string') continue;
        const match = V2_TRANSFER_TTL_RE.exec(note);
        if (match) {
          const seconds = Number(match[1]);
          if (Number.isInteger(seconds) && seconds > 0) ttls.push(seconds);
        }
      }
    }
  }
  return ttls;
}

function v2MaxTTL(row) {
  let maxTTL = 0;
  for (const ttl of v2SignedTTLs(row)) {
    if (ttl > maxTTL) maxTTL = ttl;
  }
  return maxTTL;
}

function v2CapPresets(maxTTL) {
  if (!Number.isInteger(maxTTL) || maxTTL <= 0) return [];
  return VALIDITY_CAP_PRESETS_EXEC.filter((sec) => sec < maxTTL).reverse();
}

function v2PickupText(row) {
  if (row && row.pickup_text) return row.pickup_text;
  if (!row || !Number.isInteger(row.pickup_seconds) || row.pickup_seconds <= 0) {
    const review = (row && row.review) || {};
    const kind = (review.headlines || []).includes(NO_ACCOUNT_TEXT) ? '' : review.kind;
    return kind === 'command_job' || kind === 'transfer' ? NO_ACCOUNT_TEXT : '';
  }
  const cap = Number.isInteger(row.validity_cap_seconds) && row.validity_cap_seconds > 0 ? row.validity_cap_seconds : 0;
  let minTTL = 0;
  let maxTTL = 0;
  for (const ttl of v2SignedTTLs(row)) {
    const eff = cap > 0 ? Math.min(ttl, cap) : ttl;
    if (minTTL === 0 || eff < minTTL) minTTL = eff;
    if (eff > maxTTL) maxTTL = eff;
  }
  if (minTTL === 0 && cap > 0) {
    minTTL = cap;
    maxTTL = cap;
  }
  const base = 'Signed when the agent picks it up (within ' + String(row.pickup_seconds) + ' s of approval)';
  if (minTTL <= 0) return base + '.';
  const validity = maxTTL > minTTL ? (String(minTTL) + '–' + String(maxTTL) + ' s') : (String(minTTL) + ' s');
  return base + ', then valid ' + validity + '.';
}

function fmtUTCHMS(date) {
  return date.toISOString().slice(11, 19);
}

function formatRevokeResult(data) {
  if (data && data.effect === 'signer_copy_erased') {
    const signed = data.signed_at ? new Date(data.signed_at) : null;
    const expires = data.expires_at ? new Date(data.expires_at) : null;
    if (signed && expires && !Number.isNaN(signed.getTime()) && !Number.isNaN(expires.getTime())) {
      const stopByMs = expires.getTime() + GATE_SKEW_SECONDS * 1000;
      const stopBy = new Date(stopByMs);
      const maxSecs = Math.max(0, Math.ceil((stopByMs - signed.getTime()) / 1000));
      return 'Revoked. Already signed and handed to the agent at ' +
        fmtUTCHMS(signed) + '; those signatures stop working by ' +
        fmtUTCHMS(stopBy) + ' (at most ' + String(maxSecs) + ' s).';
    }
    return 'Revoked. Already signed and handed to the agent; the signer copy was erased.';
  }
  return 'Revoked. Nothing had been signed — it can no longer run.';
}

// Review strings are already neutralized by approvalreview; preserve its display bytes.
function renderV2Review(row) {
  const block = el('section', {class: 'card'});
  block.appendChild(el('p', {text: 'Plan SHA-256: ' + (row.plan_hash || '—')}));
  block.appendChild(el('p', {text: 'Expires: ' + fmtTime(row.request_expires_at)}));
  const pickupText = v2PickupText(row);
  if (pickupText) block.appendChild(el('p', {text: pickupText}));
  if (row.pruned) {
    block.appendChild(el('p', {text: row.details || 'details pruned'}));
    block.appendChild(el('p', {text: row.rationale_redacted || ''}));
    return block;
  }
  const view = row.review;
  if (!view) return block;
  for (const line of view.headlines || []) block.appendChild(el('p', {text: line}));
  for (const line of [view.sync_notice, view.reason_label, view.reason, view.summary]) {
    if (line) block.appendChild(el('p', {text: line}));
  }
  for (const item of view.items || []) {
    const command = el('section', {class: 'cmd'});
    command.appendChild(el('div', {text: item.heading || ''}));
    command.appendChild(el('div', {class: 'label', text: item.text_label || ''}));
    command.appendChild(el('div', {class: 'text', text: item.text || ''}));
    if (item.ref) command.appendChild(el('div', {text: item.ref}));
    if (item.sha256) command.appendChild(el('div', {class: 'sha', text: 'SHA-256: ' + item.sha256}));
    for (const note of item.notes || []) command.appendChild(el('div', {text: note}));
    block.appendChild(command);
  }
  const assist = view.assist || {};
  block.appendChild(el('h2', {text: 'AI advice (written by a model; it can be wrong)'}));
  for (const line of [assist.state, ...(assist.verdict || [])]) {
    if (line) block.appendChild(el('p', {text: line}));
  }
  // A place is one or two lines; those of the model start with a bar.
  if ((assist.where || []).length) block.appendChild(el('p', {text: 'Where:'}));
  for (const place of assist.where || []) {
    for (const line of place.split('\n')) block.appendChild(el('p', {text: line}));
  }
  if (assist.summary) block.appendChild(el('p', {text: 'Summary: ' + assist.summary}));
  if (assist.reason) block.appendChild(el('p', {text: 'Reason: ' + assist.reason}));
  for (const concern of assist.concerns || []) block.appendChild(el('p', {text: 'Concern: ' + concern}));
  for (const effect of assist.effects || []) block.appendChild(el('p', {text: 'Effect: ' + effect}));
  // Last, under its own heading: these are the signer's words, not the model's.
  if ((view.closing || []).length) {
    const closing = el('section', {class: 'closing'}, el('h2', {text: 'From the signer'}));
    for (const line of view.closing) closing.appendChild(el('p', {text: line}));
    block.appendChild(closing);
  }
  return block;
}

// enrollmentText says what became of an approved enrollment, '' if the row has
// no outcome. The approval alone changes nothing on the list.
function enrollmentText(outcome) {
  if (!outcome) return '';
  if (outcome.state === 'applied') return 'Approved, and the signer\'s list was changed.';
  if (outcome.reason === 'list_changed') return 'Approved, but NOTHING was enrolled: the list changed after this request was made. Ask again.';
  return 'Approved, but NOTHING was enrolled. Ask again.';
}

function renderV2Votes(votes, required) {
  const block = el('div');
  votes = votes || [];
  if (required != null) block.appendChild(el('p', {text: 'Required approvals: ' + required}));
  for (const vote of votes) block.appendChild(el('p', {text: vote.operator + ' — ' + vote.decision}));
  return block;
}

// E49 execution view; the label says whether the client reported it or the
// signer derived it.
function renderExecution(execution) {
  let text = 'Execution: ' + neutralize(execution.status || '—');
  if (execution.class) text += ' · ' + neutralize(execution.class);
  if (execution.reason) text += ' · ' + neutralize(execution.reason);
  return el('p', {text: text + ' (' + neutralize(execution.label || 'unlabelled') + ')'});
}
