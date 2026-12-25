'use strict';

let selected = null;
let listed = [];
let revision = 0; // of the list on the page; the signer refuses an older one
let checks = false; // server names are checked, at that revision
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
  document.getElementById('remove-effect').textContent = server ? removalEffect(server) : '';
  updateRemoveControls();
}

// removalEffect says what a removal does. It ends only the read leases while names
// aren't checked. Some signatures name no account: they are good for every account of a
// host key, so they go on as long as one of those is listed.
function removalEffect(server) {
  const name = neutralize(server.name);
  const keys = server.fingerprints || [];
  const same = listed.filter((other) => other.name !== server.name && (other.fingerprints || []).some((key) => keys.includes(key)));
  let text = 'Server names are not checked, so its open requests and approvals stay, and it still gets signatures once a person approves. It gets no more read leases. Deny or revoke them on the Pending page.';
  if (checks) {
    text = 'Its open requests and grants end within a second or so. It gets no more signatures' + (same.length ? ' that name its account' : '') + ', except to remove its gate. It gets no more read leases.';
  }
  if (!same.length) return text;
  return text + ' ' + same.map((other) => neutralize(other.name) + ' (' + neutralize(other.account) + ')').join(', ') +
    (same.length === 1 ? ' is the same machine and stays' : ' are the same machine and stay') + ' on the list, so signatures that name no account still work for ' + name + '.';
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
  checks = Boolean(result.data.checks);
  listed = Array.isArray(result.data.servers) ? result.data.servers : [];
  stepUp = result.data.step_up !== false;
  viewerHasPasskey = Boolean(result.data.viewer_has_passkey);
  document.getElementById('checks').textContent = checks
    ? 'Server names are checked: only these servers get signatures.'
    : 'Server names are NOT checked: any server gets signatures once a person approves.';
  renderServers(listed);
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
  const after = checks ? ' is removed. Its open approvals end within a second or so.' : ' is removed. Server names are not checked, so its open requests and approvals stay, and it still gets signatures once a person approves. It gets no more read leases.';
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
      setStatus(neutralize(name) + after + (loaded ? '' : ' The list could not be loaded.'), loaded ? 'ok' : 'error');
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
