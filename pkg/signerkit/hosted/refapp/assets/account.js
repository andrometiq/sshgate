'use strict';

let accountState = null;
let pendingDelete = null;
let busy = false;

function updateAccountControls() {
  const hasPasskey = Boolean(accountState && Array.isArray(accountState.credentials) && accountState.credentials.length > 0);
  const enrollCodeBtn = document.getElementById('enroll-with-code');
  const enrollPKBtn = document.getElementById('enroll-with-passkey');
  const delPanel = document.getElementById('delete-panel');
  const delCodeBtn = document.getElementById('delete-with-code');
  const delPKBtn = document.getElementById('delete-with-passkey');
  const delCancelBtn = document.getElementById('delete-cancel');
  if (enrollCodeBtn) enrollCodeBtn.disabled = busy;
  if (enrollPKBtn) { enrollPKBtn.hidden = !hasPasskey; enrollPKBtn.disabled = busy; }
  if (delPanel) delPanel.hidden = !pendingDelete;
  if (delCodeBtn) delCodeBtn.disabled = busy || !pendingDelete;
  if (delPKBtn) { delPKBtn.hidden = !hasPasskey; delPKBtn.disabled = busy || !pendingDelete; }
  if (delCancelBtn) delCancelBtn.disabled = busy;
}

function clearDeleteSelection() {
  pendingDelete = null;
  const code = document.getElementById('delete-totp');
  if (code) code.value = '';
  const summary = document.getElementById('delete-summary');
  if (summary) summary.textContent = '';
  updateAccountControls();
}

function selectDelete(cred) {
  pendingDelete = cred;
  const code = document.getElementById('delete-totp');
  if (code) code.value = '';
  const summary = document.getElementById('delete-summary');
  if (summary) {
    summary.textContent = 'Remove passkey #' + String(cred.id) + ' (prefix ' + neutralize(cred.credential_id_prefix || '') + ').';
  }
  updateAccountControls();
  setStatus('Confirm passkey removal with a fresh step-up verification.', '');
}

function renderAccount(data) {
  accountState = data;
  const info = document.getElementById('account-info');
  if (info) info.hidden = false;
  const userEl = document.getElementById('account-username');
  if (userEl) userEl.textContent = neutralize(data.username || '—');
  const roleEl = document.getElementById('account-role');
  if (roleEl) roleEl.textContent = neutralize(data.role || '—');
  const totpEl = document.getElementById('account-totp');
  if (totpEl) totpEl.textContent = data.has_totp ? 'Yes' : 'No';

  const list = document.getElementById('passkey-list');
  if (list) {
    list.textContent = '';
    const creds = Array.isArray(data.credentials) ? data.credentials : [];
    if (!creds.length) {
      list.appendChild(el('p', {class: 'meta', text: 'No passkeys registered yet.'}));
    }
    const lastFactor = !data.has_totp && creds.length <= 1;
    for (const cred of creds) {
      const row = el('div', {class: 'row'});
      row.appendChild(el('span', {
        class: 'mono',
        text: '#' + String(cred.id) + ' · ' + neutralize(cred.credential_id_prefix || ''),
      }));
      row.appendChild(el('span', {class: 'meta', text: 'added ' + fmtTime(cred.created_at)}));
      const removeBtn = el('button', {class: 'danger', type: 'button', text: 'Remove'});
      if (lastFactor) {
        removeBtn.disabled = true;
        row.appendChild(removeBtn);
        row.appendChild(el('span', {class: 'meta', text: 'Last factor — add another passkey or TOTP before removing.'}));
      } else {
        removeBtn.addEventListener('click', function () { selectDelete(cred); });
        row.appendChild(removeBtn);
      }
      list.appendChild(row);
    }
  }
  updateAccountControls();
}

async function loadAccount() {
  const result = await apiGet('/auth/webauthn/credentials');
  if (!result.ok || !result.data) {
    setStatus('Could not load passkey details.', 'error');
    return false;
  }
  renderAccount(result.data);
  return true;
}

async function registerWithCode() {
  if (busy) return;
  const input = document.getElementById('enroll-totp');
  const code = input ? input.value.trim() : '';
  if (!code) { setStatus('Enter your current 6-digit TOTP code first.', 'error'); return; }
  busy = true;
  updateAccountControls();
  setStatus('Follow your browser passkey prompt…', '');
  try {
    await webauthnRegister({current_totp: code});
    if (input) input.value = '';
    clearDeleteSelection();
    if (await loadAccount()) setStatus('Passkey registered.', 'ok');
  } catch (error) {
    if (input) input.value = '';
    setStatus((error && error.message) || 'Could not register passkey.', 'error');
  } finally {
    busy = false;
    updateAccountControls();
  }
}

async function registerWithPasskey() {
  if (busy) return;
  busy = true;
  updateAccountControls();
  setStatus('Verify with an existing passkey first…', '');
  try {
    const stepUp = await webauthnStepUp();
    setStatus('Follow your browser prompt to register the new passkey…', '');
    await webauthnRegister({step_up_webauthn: stepUp});
    clearDeleteSelection();
    if (await loadAccount()) setStatus('Passkey registered.', 'ok');
  } catch (error) {
    setStatus((error && error.message) || 'Could not register passkey.', 'error');
  } finally {
    busy = false;
    updateAccountControls();
  }
}

async function deleteSelected(usePasskey) {
  if (busy || !pendingDelete) return;
  const input = document.getElementById('delete-totp');
  const body = {};
  busy = true;
  updateAccountControls();
  try {
    if (usePasskey) {
      setStatus('Verify with a passkey to confirm removal…', '');
      body.step_up_webauthn = await webauthnStepUp();
    } else {
      const code = input ? input.value.trim() : '';
      if (!code) { setStatus('Enter your 6-digit TOTP code to confirm removal.', 'error'); return; }
      body.step_up_totp = code;
      setStatus('Removing passkey…', '');
    }
    const targetID = pendingDelete.id;
    const result = await apiPost('/auth/webauthn/credentials/' + encodeURIComponent(String(targetID)) + '/delete', body, {keep401: true});
    if (input) input.value = '';
    if (result.status === 401 && result.data && result.data.error === 'factor step-up required') {
      setStatus('Factor step-up required: enter a fresh code or verify with a passkey.', 'error');
      return;
    }
    if (result.status === 401) { gotoLogin(); return; }
    if (!result.ok) {
      setStatus((result.data && result.data.error) || 'Could not remove passkey.', 'error');
      return;
    }
    clearDeleteSelection();
    if (await loadAccount()) setStatus('Passkey #' + String(targetID) + ' removed.', 'ok');
  } catch (error) {
    if (input) input.value = '';
    setStatus((error && error.message) || 'Could not remove passkey.', 'error');
  } finally {
    busy = false;
    updateAccountControls();
  }
}

document.getElementById('enroll-with-code').addEventListener('click', function () { registerWithCode(); });
document.getElementById('enroll-with-passkey').addEventListener('click', function () { registerWithPasskey(); });
document.getElementById('delete-with-code').addEventListener('click', function () { deleteSelected(false); });
document.getElementById('delete-with-passkey').addEventListener('click', function () { deleteSelected(true); });
document.getElementById('delete-cancel').addEventListener('click', function () { clearDeleteSelection(); setStatus('', ''); });
document.getElementById('logout').addEventListener('click', function (event) { event.preventDefault(); logout(); });
loadAccount();
