'use strict';

const params = new URLSearchParams(location.search);
const isV2 = params.has('h');
const requestID = params.get(isV2 ? 'h' : 'id') || '';
const requestPath = (isV2 ? '/ui/v2/request/' : '/ui/request/') + encodeURIComponent(requestID);
let voteChallenge = null;
let resolved = false;
let displayFailed = false;
let voted = false;
let approvalIgnored = false; // the viewer's own machine: only their deny counts
let submitting = false;
let canCancel = false;
let cancelArmed = false;
let planHash = '';
let viewerHasPasskey = false;
let pendingStepUpAction = null;
let pickupSeconds = 0;
let outcome = '';
let maxStepTTL = 0;
let preparing = null; // the timer of a page whose request can't be approved yet
const validityCapStorageKey = isV2 && requestID ? 'sshgate:validity-cap:' + requestID : '';
document.getElementById('request-id').textContent = requestID ? 'Request ' + neutralize(requestID) : 'No request id given';

function readSavedValidityCap() {
  if (!validityCapStorageKey || typeof sessionStorage === 'undefined') return '';
  try {
    return String(sessionStorage.getItem(validityCapStorageKey) || '');
  } catch (_) {
    return '';
  }
}

function writeSavedValidityCap(value) {
  if (!validityCapStorageKey || typeof sessionStorage === 'undefined') return;
  try {
    const trimmed = String(value || '').trim();
    if (trimmed === '') sessionStorage.removeItem(validityCapStorageKey);
    else sessionStorage.setItem(validityCapStorageKey, trimmed);
  } catch (_) {}
}

function clearSavedValidityCap() {
  writeSavedValidityCap('');
}

function terminal(status) {
  return ['approved', 'denied', 'timeout', 'error', 'expired', 'canceled'].includes(status);
}

function populateValidityCap(restore) {
  const select = document.getElementById('validity-cap');
  if (!select) return;
  select.textContent = '';
  const presets = isV2 && pickupSeconds > 0 ? v2CapPresets(maxStepTTL) : [];
  if (!presets.length) {
    select.value = '';
    if (restore) clearSavedValidityCap();
    return;
  }
  select.appendChild(el('option', {value: '', text: 'Default (' + String(maxStepTTL) + ' s)'}));
  const validValues = new Set(['']);
  for (const sec of presets) {
    const value = String(sec);
    validValues.add(value);
    select.appendChild(el('option', {value, text: value + ' s'}));
  }
  const saved = restore ? readSavedValidityCap() : '';
  if (saved && validValues.has(saved)) {
    select.value = saved;
  } else {
    select.value = '';
    if (restore && saved) clearSavedValidityCap();
  }
}

function updateVoteControls() {
  const disabled = resolved || voted || submitting || !voteChallenge;
  const actions = voteChallenge && voteChallenge.allowed_actions || [];
  document.getElementById('approve').disabled = disabled || displayFailed || approvalIgnored || !actions.includes('approve');
  document.getElementById('deny').disabled = disabled || !actions.includes('deny');
  document.getElementById('actions').hidden = resolved || voted;
  if (resolved || (voted && !canCancel)) document.getElementById('step-up').hidden = true;
  const ownMachine = document.getElementById('own-machine');
  ownMachine.hidden = resolved || voted || !approvalIgnored;
  ownMachine.textContent = ownMachine.hidden ? '' : 'This is your own machine. Another operator must approve; you can deny.';
  const hasCapPresets = isV2 && pickupSeconds > 0 && v2CapPresets(maxStepTTL).length > 0;
  const capRow = document.getElementById('validity-cap-row');
  if (capRow) capRow.hidden = resolved || voted || !hasCapPresets || !actions.includes('approve');
  const capSelect = document.getElementById('validity-cap');
  if (capSelect) capSelect.disabled = document.getElementById('approve').disabled || !hasCapPresets;
  document.getElementById('admin-actions').hidden = resolved || !canCancel;
  const cancel = document.getElementById('cancel');
  cancel.disabled = submitting;
  cancel.textContent = cancelArmed ? 'Confirm cancel' : 'Cancel request';
  const pkRow = document.getElementById('step-up-passkey-row');
  if (pkRow) pkRow.hidden = !viewerHasPasskey;
  const pkBtn = document.getElementById('step-up-passkey');
  if (pkBtn) pkBtn.disabled = submitting || !viewerHasPasskey || !pendingStepUpAction;
}

async function load() {
  clearTimeout(preparing);
  voteChallenge = null;
  approvalIgnored = false;
  canCancel = false;
  cancelArmed = false;
  viewerHasPasskey = false;
  pendingStepUpAction = null;
  pickupSeconds = 0;
  outcome = '';
  maxStepTTL = 0;
  populateValidityCap(false);
  updateVoteControls();
  if (!requestID) { setStatus('No request id in the URL.', 'error'); return; }
  const result = await apiGet(requestPath);
  if (result.status === 404) { setStatus('Unknown request.', 'error'); return; }
  if (!result.ok) { setStatus('Could not load the request.', 'error'); return; }
  const request = result.data;
  displayFailed = !isV2 && Boolean(request.display_failed);
  pickupSeconds = isV2 && Number.isInteger(request.pickup_seconds) && request.pickup_seconds > 0 ? request.pickup_seconds : 0;
  outcome = isV2 && request.outcome || '';
  maxStepTTL = pickupSeconds > 0 ? v2MaxTTL(request) : 0;
  const integrity = document.getElementById('integrity');
  integrity.textContent = '';
  if (isV2) {
    integrity.appendChild(renderV2Review(request));
    if (request.revoked_at) integrity.appendChild(el('p', {text: 'Revoked: ' + fmtTime(request.revoked_at)}));
    if (outcome) integrity.appendChild(el('p', {text: outcome}));
    else if (request.execution) integrity.appendChild(renderExecution(request.execution));
    if (request.enrollment) integrity.appendChild(el('p', {text: enrollmentText(request.enrollment)}));
  } else integrity.appendChild(el('p', {text: neutralize(request.legacy_label || 'Legacy v1 request')}));
  if (displayFailed) integrity.appendChild(el('p', {text: 'Command display unavailable; approval refused.'}));
  if (request.terminal_reason) integrity.appendChild(el('p', {text: neutralize(request.terminal_reason)}));
  for (const command of request.command_details || []) integrity.appendChild(renderCommand(command, {prominent: true}));
  document.getElementById('requester').textContent = isV2 ? (request.review && request.review.requester || '—') : neutralize(request.client_id || '—');
  document.getElementById('submitted').textContent = fmtTime(isV2 ? request.review && request.review.submitted_at : request.created_at);
  document.getElementById('request-status').textContent = neutralize(request.approval_status || request.status || '—');
  const tally = document.getElementById('tally');
  tally.textContent = '';
  tally.appendChild(isV2 ? renderV2Votes(request.votes, request.required_approvals) : renderTally(request.tally, true));
  document.getElementById('detail').hidden = false;
  resolved = terminal(request.approval_status || request.status) || Boolean(request.terminal_reason);
  voted = voted || Boolean(request.viewer_vote);
  voteChallenge = request.vote_challenge || null;
  approvalIgnored = Boolean(request.viewer_approval_ignored);
  canCancel = Boolean(request.viewer_can_cancel);
  viewerHasPasskey = Boolean(request.viewer_has_passkey);
  planHash = typeof request.plan_hash === 'string' ? request.plan_hash : '';
  document.getElementById('approve').textContent = isV2 && request.review ? request.review.approve_label : 'Approve';
  if (resolved || voted) clearSavedValidityCap();
  populateValidityCap(!resolved && !voted);
  updateVoteControls();
  const allowed = voteChallenge && voteChallenge.allowed_actions || []; // null for an admin
  if (isV2 && request.enrollment) setEnrollmentStatus(request.enrollment);
  else if (resolved) setStatus('This request is already ' + neutralize(request.terminal_reason || request.approval_status || request.status) + '.', '');
  else if (voted) setStatus(request.viewer_vote ? 'Your ' + neutralize(request.viewer_vote) + ' vote is recorded.' : 'Your vote is recorded.', '');
  else if (isV2 && !approvalIgnored && allowed.includes('deny') && !allowed.includes('approve')) {
    // The AI advice is still on its way: Deny only, for a few seconds.
    setStatus('The signer still prepares this request. You can approve it in a few seconds.', '');
    preparing = setTimeout(reloadPrepared, 1000);
  }
}

async function reloadPrepared() {
  if (submitting) { // a vote can end without loading the page again
    preparing = setTimeout(reloadPrepared, 1000);
    return;
  }
  const asked = pendingStepUpAction; // a Deny that waits for its proof goes on
  setStatus('', '');
  try {
    await load();
  } catch {
    setStatus('Could not load the request. Trying again…', 'error');
    pendingStepUpAction = asked;
    preparing = setTimeout(reloadPrepared, 1000);
    return;
  }
  if (!asked || resolved || voted || !voteChallenge) return;
  pendingStepUpAction = asked;
  updateVoteControls();
  askForStepUp();
}

function askForStepUp() {
  setStatus(viewerHasPasskey
    ? 'Step-up required: enter your 6-digit code or verify with a passkey, then submit again.'
    : 'Step-up required: enter your 6-digit code and submit again.', 'error');
}

function setEnrollmentStatus(outcome) {
  setStatus(enrollmentText(outcome), outcome.state === 'applied' ? 'ok' : 'error');
}

async function vote(decision, stepUpWebAuthn) {
  if ((decision === 'approve' && displayFailed) || (decision === 'approve' && approvalIgnored) || resolved || voted || submitting || !voteChallenge || !voteChallenge.allowed_actions.includes(decision)) return;
  const approvedPickupSeconds = pickupSeconds;
  const code = document.getElementById('step-up-code').value.trim();
  const body = {challenge: voteChallenge.challenge};
  if (decision === 'approve' && isV2 && pickupSeconds > 0) {
    const capEl = document.getElementById('validity-cap');
    const rawCap = capEl ? String(capEl.value || '').trim() : '';
    writeSavedValidityCap(rawCap);
    if (rawCap !== '') {
      const capVal = Number(rawCap);
      if (Number.isInteger(capVal) && v2CapPresets(maxStepTTL).includes(capVal)) {
        body.validity_cap_seconds = capVal;
      }
    }
  }
  if (stepUpWebAuthn) body.step_up_webauthn = stepUpWebAuthn;
  else if (code) body.step_up_totp = code;
  submitting = true;
  updateVoteControls();
  setStatus('Submitting…', '');
  try {
    const result = await apiPost(requestPath + '/' + decision, body, {keep401: true});
    // Only "busy — retry" spent nothing; after any other answer a kept code
    // would be resent stale and count as a wrong one.
    if (!(result.status === 503 && result.data && result.data.error === 'busy — retry')) document.getElementById('step-up-code').value = '';
    if (result.status === 401 && result.data && result.data.error === 'step-up required') {
      pendingStepUpAction = {kind: 'vote', decision};
      document.getElementById('step-up').hidden = false;
      askForStepUp();
      return;
    }
    if (result.status === 401) { gotoLogin(); return; }
    if (result.status === 409) {
      pendingStepUpAction = null;
      setStatus((result.data && result.data.error) || 'This request was already resolved.', 'error');
      await load();
      return;
    }
    if (result.status === 503 && result.data && typeof result.data.error === 'string' && result.data.error.startsWith('busy')) {
      const freshCode = result.data.error === 'busy — retry with a fresh code';
      const freshPasskey = result.data.error === 'busy — retry with a fresh passkey check';
      if (freshCode || freshPasskey) {
        pendingStepUpAction = {kind: 'vote', decision};
        document.getElementById('step-up').hidden = false;
      }
      const suffix = freshPasskey ? ' Verify with your passkey again.' : (freshCode ? ' Wait for the next authenticator code.' : '');
      setStatus('The signer is busy — tap again.' + suffix, 'error');
      return;
    }
    if (result.status === 404) { setStatus('Unknown request.', 'error'); return; }
    if (!result.ok) { setStatus((result.data && result.data.error) || 'Could not record your vote.', 'error'); return; }
    clearSavedValidityCap();
    pendingStepUpAction = null;
    voted = true;
    const decisionState = result.data.decision;
    const enrollment = result.data.enrollment;
    await load();
    const effPickup = pickupSeconds || approvedPickupSeconds;
    if (enrollment) setEnrollmentStatus(enrollment);
    else if (outcome) setStatus(outcome, 'ok');
    else if (decisionState === 'approved') {
      setStatus(isV2
        ? (effPickup > 0
          ? 'Approved — will be signed when the agent picks it up (within ' + String(effPickup) + ' s).'
          : 'Approved — awaiting execution.')
        : 'Approved — signatures minted.', 'ok');
    } else if (decisionState === 'denied') setStatus('Denied.', '');
    else setStatus('Recorded — awaiting more approvals.', '');
  } finally {
    submitting = false;
    updateVoteControls();
  }
}

// Admin cancel: the first click arms, the second sends. The server enforces
// the admin role; the hint only shows the control. With step-up on, a cancel
// needs a proof unless one was verified in this session in the last five
// minutes; a 401 shows the step-up box and keeps the control armed.
async function cancelRequest(stepUpWebAuthn) {
  if (resolved || submitting || !canCancel) return;
  if (!cancelArmed && !stepUpWebAuthn) { cancelArmed = true; updateVoteControls(); return; }
  cancelArmed = false;
  const code = document.getElementById('step-up-code').value.trim();
  const body = isV2 ? {plan_hash: planHash} : {};
  if (stepUpWebAuthn) body.step_up_webauthn = stepUpWebAuthn;
  else if (code) body.step_up_totp = code;
  submitting = true;
  updateVoteControls();
  setStatus('Canceling…', '');
  try {
    const result = await apiPost(requestPath + '/cancel', body, {keep401: true});
    // As for votes, only "busy — retry" leaves the code unspent.
    if (!(result.status === 503 && result.data && result.data.error === 'busy — retry')) document.getElementById('step-up-code').value = '';
    if (result.status === 401 && result.data && result.data.error === 'step-up required') {
      pendingStepUpAction = {kind: 'cancel'};
      document.getElementById('step-up').hidden = false;
      cancelArmed = true;
      setStatus(viewerHasPasskey
        ? 'Step-up required: enter your 6-digit code or verify with a passkey, then press Confirm cancel.'
        : 'Step-up required: enter your 6-digit code and press Confirm cancel.', 'error');
      return;
    }
    if (result.status === 401) { gotoLogin(); return; }
    if (result.status === 503 && result.data && typeof result.data.error === 'string' && result.data.error.startsWith('busy')) {
      const freshPasskey = result.data.error === 'busy — retry with a fresh passkey check';
      if (freshPasskey) {
        pendingStepUpAction = {kind: 'cancel'};
        document.getElementById('step-up').hidden = false;
        cancelArmed = true;
      }
      setStatus('The signer is busy — tap again.' + (freshPasskey ? ' Verify with your passkey again.' : ''), 'error');
      return;
    }
    if (result.status === 409) {
      pendingStepUpAction = null;
      setStatus((result.data && result.data.error) || 'This request was already resolved.', 'error');
      await load();
      return;
    }
    if (result.status === 403) { setStatus('Only an admin can cancel a request.', 'error'); return; }
    if (result.status === 404) { setStatus('Unknown request.', 'error'); return; }
    if (!result.ok) { setStatus((result.data && result.data.error) || 'Could not cancel the request.', 'error'); return; }
    clearSavedValidityCap();
    pendingStepUpAction = null;
    await load();
    setStatus('Canceled.', 'ok');
  } finally {
    submitting = false;
    updateVoteControls();
  }
}

async function stepUpWithPasskey() {
  if (submitting || !viewerHasPasskey || !pendingStepUpAction) return;
  const action = pendingStepUpAction;
  submitting = true;
  updateVoteControls();
  setStatus('Waiting for your passkey…', '');
  let proof;
  try {
    proof = await webauthnStepUp();
  } catch (error) {
    setStatus((error && error.message) || 'Passkey verification failed.', 'error');
    submitting = false;
    updateVoteControls();
    return;
  }
  submitting = false;
  updateVoteControls();
  if (action.kind === 'vote') await vote(action.decision, proof);
  else if (action.kind === 'cancel') await cancelRequest(proof);
}

const validityCapSelect = document.getElementById('validity-cap');
if (validityCapSelect) validityCapSelect.addEventListener('change', function () { writeSavedValidityCap(validityCapSelect.value); });
document.getElementById('step-up-passkey').addEventListener('click', function () { stepUpWithPasskey(); });
document.getElementById('cancel').addEventListener('click', function () { cancelRequest(); });
document.getElementById('approve').addEventListener('click', function () { vote('approve'); });
document.getElementById('deny').addEventListener('click', function () { vote('deny'); });
document.getElementById('logout').addEventListener('click', function (event) { event.preventDefault(); logout(); });
load();
