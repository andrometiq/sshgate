'use strict';

let selected = null;
let viewerHasPasskey = false;
let busy = false;

function updateRevokeControls() {
  document.getElementById('revoke-panel').hidden = !selected;
  document.getElementById('revoke-with-code').disabled = busy || !selected;
  const passkey = document.getElementById('revoke-with-passkey');
  passkey.hidden = !viewerHasPasskey;
  passkey.disabled = busy || !selected;
  document.getElementById('revoke-cancel').disabled = busy;
}

function revokeText(client) {
  const open = Number(client.open_requests) || 0;
  let text = 'Revoke ' + neutralize(client.id) + '? It is locked out at once';
  if (open === 1) text += ' and its 1 open request ends';
  else if (open > 1) text += ' and its ' + String(open) + ' open requests end';
  text += ". Its reads end within 15 minutes on servers with the read lease on; elsewhere, remove its key line there. This can't be undone.";
  if (client.policy_requester) text += ' Policy requests end for good: only this client can make them.';
  return text;
}

// select opens the confirm panel for client, null closes it. A code typed for
// one machine must not go out for another, so the box empties each time.
function select(client) {
  selected = client;
  document.getElementById('revoke-code').value = '';
  document.getElementById('revoke-summary').textContent = client ? revokeText(client) : '';
  updateRevokeControls();
}

function renderClients(clients) {
  const list = document.getElementById('list');
  list.textContent = '';
  if (!clients.length) list.appendChild(el('div', {class: 'empty', text: 'No machines yet.'}));
  for (const client of clients) {
    const card = el('article', {class: 'card'});
    card.appendChild(el('div', {class: 'rid', text: neutralize(client.id)}));
    const open = Number(client.open_requests) || 0;
    card.appendChild(el('div', {class: 'meta', text: [
      ...(client.for_agent ? ['for agents'] : []),
      client.owner ? 'owner ' + neutralize(client.owner) : 'no owner',
      'added ' + fmtTime(client.created_at),
      'key since ' + fmtTime(client.token_at),
      String(open) + (open === 1 ? ' open request' : ' open requests'),
    ].join(' · ')}));
    if (client.notice) card.appendChild(el('p', {text: neutralize(client.notice)}));
    if (client.revoked_at) {
      card.appendChild(el('p', {text: 'Revoked ' + fmtTime(client.revoked_at) + ' by ' + neutralize(client.revoked_by || '—')}));
    } else {
      const button = el('button', {class: 'danger', type: 'button', text: 'Revoke'});
      button.addEventListener('click', function () {
        if (busy) return;
        select(client);
        setStatus('', '');
      });
      card.appendChild(el('div', {class: 'actions'}, button));
    }
    list.appendChild(card);
  }
}

async function loadClients() {
  const result = await apiGet('/ui/clients');
  if (!result.ok || !result.data) {
    setStatus((result.data && result.data.error) || 'Could not load the clients.', 'error');
    return false;
  }
  viewerHasPasskey = Boolean(result.data.viewer_has_passkey);
  renderClients(Array.isArray(result.data.clients) ? result.data.clients : []);
  updateRevokeControls();
  return true;
}

const refusals = {
  already_revoked: 'This client is already revoked.',
  'unknown client': 'Unknown client.',
  'operator or admin role required': 'operator or admin role required',
};

async function revokeSelected(usePasskey) {
  if (busy || !selected) return;
  const id = selected.id;
  const codeBox = document.getElementById('revoke-code');
  const body = {};
  if (!usePasskey) {
    body.step_up_totp = codeBox.value.trim();
    if (!body.step_up_totp) { setStatus('Enter your 6-digit code to revoke.', 'error'); return; }
  }
  busy = true;
  updateRevokeControls();
  try {
    if (usePasskey) {
      setStatus('Waiting for your passkey…', '');
      body.step_up_webauthn = await webauthnStepUp();
    }
    setStatus('Revoking…', '');
    const result = await apiPost('/ui/clients/' + encodeURIComponent(id) + '/revoke', body, {keep401: true});
    const error = (result.data && typeof result.data.error === 'string' && result.data.error) || '';
    // Only "busy — retry" spent nothing; after any other answer a kept code
    // would be resent stale and count as a wrong one.
    if (!(result.status === 503 && error === 'busy — retry')) codeBox.value = '';
    if (result.status === 401 && error === 'factor step-up required') {
      setStatus('Enter a fresh code or verify with a passkey.', 'error');
      return;
    }
    if (result.status === 401) { gotoLogin(); return; }
    if (result.status === 503 && error.startsWith('busy')) {
      const suffix = error.endsWith('fresh code') ? ' Wait for a fresh code.' : (error.endsWith('fresh passkey check') ? ' Verify with your passkey again.' : '');
      setStatus('The signer is busy — tap again.' + suffix, 'error');
      return;
    }
    if (result.status === 429) { setStatus(neutralize(error || 'Too many tries; wait a little.'), 'error'); return; }
    // The machine's state may have changed, so the list is read again.
    select(null);
    if (!(await loadClients()) && result.ok) {
      setStatus(neutralize(id) + ' is revoked, but the list could not be loaded.', 'error');
    } else if (result.ok) setStatus(neutralize(id) + ' is revoked.', 'ok');
    else setStatus(refusals[error] || 'Could not revoke ' + neutralize(id) + '; check the list.', 'error');
  } catch (error) {
    setStatus((error && error.message) || 'Could not revoke the client.', 'error');
  } finally {
    busy = false;
    updateRevokeControls();
  }
}

document.getElementById('revoke-with-code').addEventListener('click', function () { return revokeSelected(false); });
document.getElementById('revoke-with-passkey').addEventListener('click', function () { return revokeSelected(true); });
document.getElementById('revoke-cancel').addEventListener('click', function () { select(null); setStatus('', ''); });
document.getElementById('logout').addEventListener('click', function (event) { event.preventDefault(); logout(); });
loadClients();
