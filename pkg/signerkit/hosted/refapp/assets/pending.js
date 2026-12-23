'use strict';

let nextOffset = 0;
let nextCursor = null;
let moreV1 = true;
let moreV2 = true;
let loading = false;
let viewerCanCancel = false;
let viewerHasPasskey = false;
let hasV2Pending = false;
let denyAllSnapshot = null;
let denyAllBusy = false;
let liveLoading = false;
let revokeBusy = false;
let pendingRevokeHandle = null;
let liveRevokeButtons = [];

function updateDenyAllControls() {
  const actions = document.getElementById('deny-all-actions');
  const openBtn = document.getElementById('deny-all-open');
  const panel = document.getElementById('deny-all-panel');
  const confirmBtn = document.getElementById('deny-all-confirm');
  const cancelBtn = document.getElementById('deny-all-cancel');
  const pkRow = document.getElementById('deny-all-passkey-row');
  const pkBtn = document.getElementById('deny-all-passkey');
  if (actions) actions.hidden = !viewerCanCancel || !hasV2Pending || Boolean(denyAllSnapshot);
  if (openBtn) openBtn.disabled = denyAllBusy;
  if (panel) panel.hidden = !denyAllSnapshot;
  if (confirmBtn) confirmBtn.disabled = denyAllBusy || !denyAllSnapshot;
  if (cancelBtn) cancelBtn.disabled = denyAllBusy;
  if (pkRow) pkRow.hidden = !viewerHasPasskey;
  if (pkBtn) pkBtn.disabled = denyAllBusy || !denyAllSnapshot || !viewerHasPasskey;
}

function resetDenyAll() {
  denyAllSnapshot = null;
  const items = document.getElementById('deny-all-items');
  if (items) items.textContent = '';
  const summary = document.getElementById('deny-all-summary');
  if (summary) summary.textContent = '';
  const warn = document.getElementById('deny-all-v1-warning');
  if (warn) { warn.textContent = ''; warn.hidden = true; }
  const stepUp = document.getElementById('deny-all-step-up');
  if (stepUp) stepUp.hidden = true;
  const code = document.getElementById('deny-all-step-up-code');
  if (code) code.value = '';
  updateDenyAllControls();
}

function renderDenyAllSnapshot(snap) {
  const summary = document.getElementById('deny-all-summary');
  const count = Array.isArray(snap.items) ? snap.items.length : 0;
  if (summary) summary.textContent = 'Confirming will cancel ' + count + ' pending v2 approval' + (count === 1 ? '' : 's') + '.';
  const warn = document.getElementById('deny-all-v1-warning');
  if (warn) {
    const v1 = Number.isInteger(snap.v1_pending_count) ? snap.v1_pending_count : 0;
    if (v1 > 0) {
      warn.textContent = String(v1) + ' legacy v1 request' + (v1 === 1 ? ' is' : 's are') + ' not included and must be canceled individually.';
      warn.hidden = false;
    } else {
      warn.textContent = '';
      warn.hidden = true;
    }
  }
  const container = document.getElementById('deny-all-items');
  if (container) {
    container.textContent = '';
    for (const item of snap.items || []) {
      const card = el('article', {class: 'cmd'});
      card.appendChild(el('div', {class: 'label', text: neutralize(item.handle || '') + ' · ' + neutralize(item.kind || '')}));
      card.appendChild(el('div', {class: 'meta', text: 'from ' + (item.requester || '—') + ' · expires ' + fmtTime(item.expires_at)}));
      for (const cmd of item.commands || []) {
        card.appendChild(el('div', {class: 'text', text: String(cmd)}));
      }
      container.appendChild(card);
    }
  }
  updateDenyAllControls();
}

async function openDenyAll() {
  if (denyAllBusy || !viewerCanCancel) return;
  denyAllBusy = true;
  updateDenyAllControls();
  setStatus('Loading snapshot…', '');
  try {
    const result = await apiPost('/ui/v2/deny-all/snapshot', {}, {keep401: true});
    if (result.status === 401) { gotoLogin(); return; }
    if (result.status === 403) { setStatus('Only an admin can deny all pending approvals.', 'error'); return; }
    if (result.status === 409) {
      let msg = (result.data && result.data.error) || 'Nothing pending.';
      const v1 = result.data && Number.isInteger(result.data.v1_pending_count) ? result.data.v1_pending_count : 0;
      if (v1 > 0) msg += ' (' + v1 + ' legacy v1 pending — cancel individually.)';
      setStatus(msg, 'error');
      return;
    }
    if (!result.ok || !result.data) {
      setStatus((result.data && result.data.error) || 'Could not create deny-all snapshot.', 'error');
      return;
    }
    denyAllSnapshot = result.data;
    const stepUp = document.getElementById('deny-all-step-up');
    if (stepUp) stepUp.hidden = true;
    const code = document.getElementById('deny-all-step-up-code');
    if (code) code.value = '';
    renderDenyAllSnapshot(denyAllSnapshot);
    setStatus('', '');
  } finally {
    denyAllBusy = false;
    updateDenyAllControls();
  }
}

async function confirmDenyAll(stepUpWebAuthn) {
  if (denyAllBusy || !denyAllSnapshot) return;
  const codeEl = document.getElementById('deny-all-step-up-code');
  const code = codeEl ? codeEl.value.trim() : '';
  const body = {snapshot_id: denyAllSnapshot.snapshot_id, challenge: denyAllSnapshot.challenge};
  if (stepUpWebAuthn) body.step_up_webauthn = stepUpWebAuthn;
  else if (code) body.step_up_totp = code;
  denyAllBusy = true;
  updateDenyAllControls();
  setStatus('Canceling pending approvals…', '');
  try {
    const result = await apiPost('/ui/v2/deny-all/confirm', body, {keep401: true});
    if (codeEl && !(result.status === 503 && result.data && result.data.error === 'busy — retry')) codeEl.value = '';
    if (result.status === 401 && result.data && result.data.error === 'step-up required') {
      const stepUp = document.getElementById('deny-all-step-up');
      if (stepUp) stepUp.hidden = false;
      setStatus(viewerHasPasskey
        ? 'Step-up required: enter your 6-digit code or verify with a passkey, then press Confirm deny all.'
        : 'Step-up required: enter your 6-digit code and press Confirm deny all.', 'error');
      return;
    }
    if (result.status === 401) { gotoLogin(); return; }
    if (result.status === 409) {
      resetDenyAll();
      setStatus((result.data && result.data.error) || 'Snapshot expired or invalid — reload and try again.', 'error');
      await load(true);
      return;
    }
    if (result.status === 503 && result.data && typeof result.data.error === 'string' && result.data.error.startsWith('busy')) {
      const freshPasskey = result.data.error === 'busy — retry with a fresh passkey check';
      if (freshPasskey) {
        const stepUp = document.getElementById('deny-all-step-up');
        if (stepUp) stepUp.hidden = false;
      }
      setStatus('The signer is busy — tap again.' + (freshPasskey ? ' Verify with your passkey again.' : ''), 'error');
      return;
    }
    if (!result.ok || !result.data) {
      setStatus((result.data && result.data.error) || 'Could not cancel pending approvals.', 'error');
      return;
    }
    const summary = result.data;
    resetDenyAll();
    await load(true);
    let text = 'Canceled ' + String(summary.canceled || 0) + '.';
    if (summary.not_attempted) text += ' Not attempted: ' + String(summary.not_attempted) + '.';
    if (summary.unknown) text += ' Unknown: ' + String(summary.unknown) + '.';
    setStatus(text, summary.unknown ? 'error' : 'ok');
  } finally {
    denyAllBusy = false;
    updateDenyAllControls();
  }
}

async function load(reset) {
  if (loading) return;
  loading = true;
  try {
    setStatus('Loading…', '');
    if (reset) {
      hasV2Pending = false;
      resetDenyAll();
      resetLiveRevoke();
    }
    const includeV1 = reset || moreV1;
    const includeV2 = reset || moreV2;
    let path = '/ui/pending?offset=' + encodeURIComponent(String(reset ? 0 : nextOffset));
    if (!reset && includeV2 && nextCursor) path += '&v2_cursor=' + encodeURIComponent(nextCursor);
    const result = await apiGet(path);
    if (!result.ok) { setStatus('Could not load pending requests.', 'error'); return; }
    const list = document.getElementById('list');
    if (reset) list.textContent = '';
    const rows = includeV1 && result.data && Array.isArray(result.data.pending) ? result.data.pending : [];
    const v2Rows = includeV2 && result.data && Array.isArray(result.data.v2_pending) ? result.data.v2_pending : [];
    if (reset) {
      viewerCanCancel = Boolean(result.data && result.data.viewer_can_cancel);
      viewerHasPasskey = Boolean(result.data && result.data.viewer_has_passkey);
    }
    if (v2Rows.length) hasV2Pending = true;
    if (reset && !rows.length && !v2Rows.length) list.appendChild(el('div', {class: 'empty', text: 'No pending requests.'}));
    for (const row of rows) {
      const card = el('article', {class: 'card'});
      card.appendChild(el('a', {
        class: 'rid',
        href: 'request.html?id=' + encodeURIComponent(row.request_id),
        text: neutralize(row.request_id),
      }));
      card.appendChild(el('div', {
        class: 'meta',
        text: 'from ' + neutralize(row.client_id) + ' · submitted ' + fmtTime(row.created_at),
      }));
      card.appendChild(el('p', {text: neutralize(row.legacy_label || 'Legacy v1 request')}));
      for (const command of row.command_details || []) card.appendChild(renderCommand(command));
      if (row.display_failed) card.appendChild(el('p', {text: 'Command display unavailable; approval refused.'}));
      card.appendChild(renderTally(row.tally, false));
      list.appendChild(card);
    }
    for (const row of v2Rows) {
      const card = el('article', {class: 'card'});
      card.appendChild(el('a', {class: 'rid', href: 'request.html?h=' + encodeURIComponent(row.record_handle), text: row.record_handle}));
      card.appendChild(el('p', {text: 'from ' + (row.review && row.review.requester || '—') + ' · ' + row.approval_status}));
      card.appendChild(renderV2Review(row));
      card.appendChild(renderV2Votes(row.votes, row.required_approvals));
      list.appendChild(card);
    }
    if (includeV1) nextOffset = result.data && Number.isInteger(result.data.next_offset) ? result.data.next_offset : (reset ? 0 : nextOffset) + rows.length;
    moreV1 = includeV1 && Boolean(result.data && result.data.has_more);
    moreV2 = includeV2 && Boolean(result.data && result.data.v2_has_more);
    if (includeV2) nextCursor = result.data && result.data.v2_next_cursor;
    document.getElementById('load-more').hidden = !moreV1 && !moreV2;
    updateDenyAllControls();
    updateLiveControls();
    if (reset) await loadLive();
    setStatus('', '');
  } finally { loading = false; }
}

function setLiveStatus(message, kind) {
  const node = document.getElementById('live-status');
  if (!node) return;
  node.textContent = message || '';
  node.className = 'status' + (kind ? ' ' + kind : '');
}

function updateLiveControls() {
  const stepUp = document.getElementById('live-step-up');
  const target = document.getElementById('live-step-up-target');
  const confirmBtn = document.getElementById('live-step-up-confirm');
  const cancelBtn = document.getElementById('live-step-up-cancel');
  const pkRow = document.getElementById('live-step-up-passkey-row');
  const pkBtn = document.getElementById('live-step-up-passkey');
  if (stepUp) stepUp.hidden = !pendingRevokeHandle;
  if (target) target.textContent = pendingRevokeHandle ? ('Confirming revoke for record ' + neutralize(pendingRevokeHandle) + '.') : '';
  if (confirmBtn) confirmBtn.disabled = revokeBusy || !pendingRevokeHandle;
  if (cancelBtn) cancelBtn.disabled = revokeBusy;
  if (pkRow) pkRow.hidden = !viewerHasPasskey;
  if (pkBtn) pkBtn.disabled = revokeBusy || !pendingRevokeHandle || !viewerHasPasskey;
  for (const btn of liveRevokeButtons) btn.disabled = revokeBusy;
}

function resetLiveRevoke() {
  pendingRevokeHandle = null;
  const code = document.getElementById('live-step-up-code');
  if (code) code.value = '';
  updateLiveControls();
}

function liveStateLabel(state) {
  if (state === 'awaiting_pickup') return 'awaiting pickup';
  if (state === 'awaiting_claim') return 'awaiting claim';
  if (state === 'signed') return 'signed';
  if (state === 'grant') return 'grant';
  return neutralize(state || '—');
}

function formatTimeLeft(seconds) {
  const total = Number.isFinite(seconds) && seconds > 0 ? Math.floor(seconds) : 0;
  if (total < 60) return String(total) + ' s';
  if (total < 3600) {
    const minutes = Math.floor(total / 60);
    const rem = total % 60;
    return rem === 0 ? (String(minutes) + ' m') : (String(minutes) + ' m ' + String(rem) + ' s');
  }
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const rem = total % 60;
  if (minutes === 0 && rem === 0) return String(hours) + ' h';
  if (rem === 0) return String(hours) + ' h ' + String(minutes) + ' m';
  return String(hours) + ' h ' + String(minutes) + ' m ' + String(rem) + ' s';
}

function formatLiveCap(seconds) {
  if (seconds >= 3600 && seconds % 3600 === 0) return String(seconds / 3600) + ' h';
  if (seconds >= 900 && seconds % 60 === 0) return String(seconds / 60) + ' min';
  return String(seconds) + ' s';
}

function renderLiveList(items) {
  const container = document.getElementById('live-list');
  if (!container) return;
  container.textContent = '';
  liveRevokeButtons = [];
  if (!Array.isArray(items) || !items.length) {
    container.appendChild(el('div', {class: 'empty', text: 'No live approvals.'}));
    updateLiveControls();
    return;
  }
  for (const item of items) {
    const handle = typeof item.record_handle === 'string' ? item.record_handle : '';
    const card = el('article', {class: 'card'});
    card.appendChild(el('a', {
      class: 'rid',
      href: 'request.html?h=' + encodeURIComponent(handle),
      text: neutralize(handle),
    }));
    let left = formatTimeLeft(item.time_left_seconds) + ' left';
    if (item.gate_skew_note) left += ' (+30 s gate skew)';
    const parts = [liveStateLabel(item.state), left];
    if (Number.isInteger(item.validity_cap_seconds) && item.validity_cap_seconds > 0) {
      parts.push('cap ' + formatLiveCap(item.validity_cap_seconds));
    }
    if (Array.isArray(item.aliases) && item.aliases.length) {
      parts.push(item.aliases.map((alias) => String(alias)).join(', '));
    }
    card.appendChild(el('div', {class: 'meta', text: parts.join(' · ')}));
    card.appendChild(el('div', {
      class: 'meta',
      text: (item.requester ? 'from ' + String(item.requester) + ' · ' : '') + 'approved by ' + String(item.decided_by || '—') + ' · ' + fmtTime(item.decided_at),
    }));
    if (item.headline) {
      card.appendChild(el('div', {class: 'mono', text: String(item.headline)}));
    }
    const actions = el('div', {class: 'actions'});
    const revokeBtn = el('button', {class: 'danger', type: 'button', text: 'Revoke'});
    revokeBtn.addEventListener('click', function () { return revokeLive(handle); });
    liveRevokeButtons.push(revokeBtn);
    actions.appendChild(revokeBtn);
    card.appendChild(actions);
    container.appendChild(card);
  }
  updateLiveControls();
}

async function loadLive() {
  if (liveLoading) return;
  liveLoading = true;
  try {
    const result = await apiGet('/ui/live');
    if (!result.ok) {
      setLiveStatus('Could not load live approvals.', 'error');
      return;
    }
    const items = result.data && Array.isArray(result.data.live) ? result.data.live : [];
    renderLiveList(items);
    setLiveStatus('', '');
  } finally {
    liveLoading = false;
  }
}

async function revokeLive(handle, stepUpWebAuthn) {
  if (revokeBusy || !handle) return;
  const codeEl = document.getElementById('live-step-up-code');
  const code = codeEl ? codeEl.value.trim() : '';
  const body = {};
  if (stepUpWebAuthn) body.step_up_webauthn = stepUpWebAuthn;
  else if (code) body.step_up_totp = code;
  revokeBusy = true;
  updateLiveControls();
  setStatus('Revoking…', '');
  try {
    const result = await apiPost('/ui/v2/request/' + encodeURIComponent(handle) + '/revoke', body, {keep401: true});
    // Only "busy — retry" spent nothing; after any other answer a kept code
    // would be resent stale and count as a wrong one.
    if (codeEl && !(result.status === 503 && result.data && result.data.error === 'busy — retry')) codeEl.value = '';
    if (result.status === 401 && result.data && result.data.error === 'step-up required') {
      pendingRevokeHandle = handle;
      updateLiveControls();
      setStatus(viewerHasPasskey
        ? 'Step-up required: enter your 6-digit code or verify with a passkey, then press Confirm revoke.'
        : 'Step-up required: enter your 6-digit code and press Confirm revoke.', 'error');
      return;
    }
    if (result.status === 401) { gotoLogin(); return; }
    if (result.status === 409) {
      resetLiveRevoke();
      const message = result.data && result.data.error === 'not_live'
        ? 'This approval is no longer live.'
        : ((result.data && result.data.error) || 'This approval is no longer live.');
      await loadLive();
      setStatus(message, 'error');
      return;
    }
    if (result.status === 503 && result.data && typeof result.data.error === 'string' && result.data.error.startsWith('busy')) {
      const freshPasskey = result.data.error === 'busy — retry with a fresh passkey check';
      if (freshPasskey) {
        pendingRevokeHandle = handle;
        updateLiveControls();
      }
      setStatus('The signer is busy — tap again.' + (freshPasskey ? ' Verify with your passkey again.' : ''), 'error');
      return;
    }
    if (result.status === 403) {
      resetLiveRevoke();
      setStatus((result.data && result.data.error) || 'Only an operator or admin can revoke an approval.', 'error');
      return;
    }
    if (result.status === 404) {
      resetLiveRevoke();
      await loadLive();
      setStatus('Unknown approval.', 'error');
      return;
    }
    if (!result.ok || !result.data) {
      setStatus((result.data && result.data.error) || 'Could not revoke the approval.', 'error');
      return;
    }
    const revokeData = result.data;
    resetLiveRevoke();
    await loadLive();
    setStatus(formatRevokeResult(revokeData), 'ok');
  } finally {
    revokeBusy = false;
    updateLiveControls();
  }
}

async function revokeLiveWithPasskey() {
  if (revokeBusy || !pendingRevokeHandle || !viewerHasPasskey) return;
  const handle = pendingRevokeHandle;
  revokeBusy = true;
  updateLiveControls();
  setStatus('Waiting for your passkey…', '');
  let proof;
  try {
    proof = await webauthnStepUp();
  } catch (error) {
    setStatus((error && error.message) || 'Passkey verification failed.', 'error');
    revokeBusy = false;
    updateLiveControls();
    return;
  }
  revokeBusy = false;
  updateLiveControls();
  await revokeLive(handle, proof);
}

async function confirmDenyAllWithPasskey() {
  if (denyAllBusy || !denyAllSnapshot || !viewerHasPasskey) return;
  denyAllBusy = true;
  updateDenyAllControls();
  setStatus('Waiting for your passkey…', '');
  let proof;
  try {
    proof = await webauthnStepUp();
  } catch (error) {
    setStatus((error && error.message) || 'Passkey verification failed.', 'error');
    denyAllBusy = false;
    updateDenyAllControls();
    return;
  }
  denyAllBusy = false;
  updateDenyAllControls();
  await confirmDenyAll(proof);
}

document.getElementById('refresh').addEventListener('click', function () { load(true); });
document.getElementById('load-more').addEventListener('click', function () { load(false); });
document.getElementById('deny-all-open').addEventListener('click', function () { openDenyAll(); });
document.getElementById('deny-all-confirm').addEventListener('click', function () { confirmDenyAll(); });
document.getElementById('deny-all-passkey').addEventListener('click', function () { confirmDenyAllWithPasskey(); });
document.getElementById('deny-all-cancel').addEventListener('click', function () { resetDenyAll(); setStatus('', ''); });
document.getElementById('live-step-up-confirm').addEventListener('click', function () { return revokeLive(pendingRevokeHandle); });
document.getElementById('live-step-up-passkey').addEventListener('click', function () { return revokeLiveWithPasskey(); });
document.getElementById('live-step-up-cancel').addEventListener('click', function () { resetLiveRevoke(); setStatus('', ''); });
document.getElementById('logout').addEventListener('click', function (event) { event.preventDefault(); logout(); });
load(true);
