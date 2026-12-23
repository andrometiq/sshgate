'use strict';

let selected = null;
let revision = 0; // of the list on the page; the signer refuses an older one
let stepUp = true;
let viewerHasPasskey = false;
let busy = false;

function updateRemoveControls() {
  document.getElementById('remove-panel').hidden = !selected;
  document.getElementById('remove-code-row').hidden = !stepUp;
  const button = document.getElementById('remove-server');
  button.textContent = stepUp ? 'Remove with code' : 'Remove';
  button.disabled = busy || !selected;
  const passkey = document.getElementById('remove-with-passkey');
  passkey.hidden = !stepUp || !viewerHasPasskey;
  passkey.disabled = busy || !selected;
  document.getElementById('remove-cancel').disabled = busy;
}

// select opens the confirm panel for a server, null closes it. A code typed for
// one server must not go out for another, so the box empties each time.
function select(server) {
  selected = server;
  document.getElementById('remove-code').value = '';
  document.getElementById('remove-summary').textContent = server ? 'Remove ' + neutralize(server.name) + ' (' + address(server) + ')?' : '';
  updateRemoveControls();
}

function address(server) {
  return neutralize(server.account) + '@' + neutralize(server.host) + ':' + neutralize(server.port);
}

function renderServers(servers) {
  const list = document.getElementById('list');
  list.textContent = '';
  if (!servers.length) list.appendChild(el('div', {class: 'empty', text: 'No servers yet.'}));
  for (const server of servers) {
    const card = el('article', {class: 'card'});
    card.appendChild(el('div', {class: 'rid', text: neutralize(server.name)}));
    card.appendChild(el('div', {class: 'meta', text: address(server) + (server.read_only ? ' · read-only' : '')}));
    for (const fingerprint of server.fingerprints || []) card.appendChild(el('div', {class: 'mono', text: neutralize(fingerprint)}));
    card.appendChild(el('div', {class: 'meta', text: 'enrolled by ' + neutralize(server.enrolled_by || '—') + ' · ' + fmtTime(server.enrolled_at)}));
    const button = el('button', {class: 'danger', type: 'button', text: 'Remove'});
    button.addEventListener('click', function () {
      if (busy) return;
      select(server);
      setStatus('', '');
    });
    card.appendChild(el('div', {class: 'actions'}, button));
    list.appendChild(card);
  }
}

async function loadServers() {
  const result = await apiGet('/ui/servers');
  if (!result.ok || !result.data) {
    // An older list must not look like the one of now.
    document.getElementById('checks').textContent = '';
    document.getElementById('list').textContent = '';
    setStatus(neutralize((result.data && result.data.error) || 'Could not load the servers.'), 'error');
    return false;
  }
  revision = result.data.revision;
  stepUp = result.data.step_up !== false;
  viewerHasPasskey = Boolean(result.data.viewer_has_passkey);
  document.getElementById('checks').textContent = result.data.checks
    ? 'Server names are checked: only these servers get signatures.'
    : 'Server names are NOT checked: any server gets signatures once a person approves.';
  renderServers(Array.isArray(result.data.servers) ? result.data.servers : []);
  updateRemoveControls();
  return true;
}

const refusals = {
  'view changed': 'The list changed meanwhile, so nothing was removed. Check it and try again.',
  'unknown server': 'This server is not on the list.',
  'operator or admin role required': 'operator or admin role required',
};

async function removeSelected(usePasskey) {
  if (busy || !selected) return;
  const name = selected.name;
  const codeBox = document.getElementById('remove-code');
  const body = {revision};
  if (stepUp && !usePasskey) {
    body.step_up_totp = codeBox.value.trim();
    if (!body.step_up_totp) { setStatus('Enter your 6-digit code to remove the server.', 'error'); return; }
  }
  busy = true;
  updateRemoveControls();
  try {
    if (usePasskey) {
      setStatus('Waiting for your passkey…', '');
      body.step_up_webauthn = await webauthnStepUp();
    }
    setStatus('Removing…', '');
    const result = await apiPost('/ui/servers/' + encodeURIComponent(name) + '/remove', body, {keep401: true});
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
    select(null);
    const loaded = await loadServers();
    if (result.ok) {
      setStatus(neutralize(name) + ' is removed. Its open approvals end within a second or so.' + (loaded ? '' : ' The list could not be loaded.'), loaded ? 'ok' : 'error');
    } else if (loaded) {
      setStatus(refusals[error] || 'Could not remove ' + neutralize(name) + '; check the list.', 'error');
    }
  } catch (error) {
    setStatus((error && error.message) || 'Could not remove the server.', 'error');
  } finally {
    busy = false;
    updateRemoveControls();
  }
}

document.getElementById('remove-server').addEventListener('click', function () { return removeSelected(false); });
document.getElementById('remove-with-passkey').addEventListener('click', function () { return removeSelected(true); });
document.getElementById('remove-cancel').addEventListener('click', function () { select(null); setStatus('', ''); });
document.getElementById('logout').addEventListener('click', function (event) { event.preventDefault(); logout(); });
loadServers();
