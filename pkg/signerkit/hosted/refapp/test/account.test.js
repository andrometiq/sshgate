'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const assets = process.env.REFAPP_ASSETS || path.join(__dirname, '..', 'assets');

class Node {
  constructor(tag) {
    this.tag = tag || 'div';
    this.children = [];
    this.value = '';
    this.hidden = false;
    this.disabled = false;
    this.attrs = {};
    this.listeners = {};
    this._text = '';
  }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((n) => n.textContent).join(''); }
  set innerHTML(v) { throw new Error('HTML injection: ' + v); }
  setAttribute(k, v) { this.attrs[k] = v; }
  appendChild(n) { this.children.push(n); return n; }
  addEventListener(k, f) { this.listeners[k] = f; }
}

async function loadAccountPage(initialData, fetchImpl) {
  const nodes = new Map();
  const gets = [];
  const posts = [];
  const context = {
    ArrayBuffer,
    Uint8Array,
    atob,
    btoa,
    console,
    PublicKeyCredential: function PublicKeyCredential() {},
    location: {pathname: '/account.html', href: ''},
    navigator: {
      credentials: {
        get: async () => ({
          id: 'pk-1',
          rawId: new Uint8Array([1]).buffer,
          type: 'public-key',
          response: {
            clientDataJSON: new Uint8Array([2]).buffer,
            authenticatorData: new Uint8Array([3]).buffer,
            signature: new Uint8Array([4]).buffer,
            userHandle: null,
          },
          getClientExtensionResults: () => ({}),
        }),
        create: async () => ({
          id: 'pk-2',
          rawId: new Uint8Array([5]).buffer,
          type: 'public-key',
          response: {
            clientDataJSON: new Uint8Array([6]).buffer,
            attestationObject: new Uint8Array([7]).buffer,
          },
          getClientExtensionResults: () => ({}),
        }),
      },
    },
    document: {
      getElementById(id) {
        if (!nodes.has(id)) {
          const n = new Node();
          n.hidden = ['account-info', 'delete-panel', 'enroll-with-passkey', 'delete-with-passkey'].includes(id);
          nodes.set(id, n);
        }
        return nodes.get(id);
      },
      createElement: (tag) => new Node(tag),
      createTextNode: (t) => { const n = new Node('#text'); n.textContent = t; return n; },
    },
  };
  context.window = context;
  context.accountData = initialData;
  context.fetch = async (url, options) => {
    if (options.method === 'GET') {
      gets.push(url);
      return {ok: true, status: 200, text: async () => JSON.stringify(context.accountData)};
    }
    const body = JSON.parse(options.body);
    posts.push({url, body});
    return fetchImpl(url, body, context);
  };
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(assets, 'app.js'), 'utf8'), context);
  vm.runInContext(fs.readFileSync(path.join(assets, 'account.js'), 'utf8'), context);
  await new Promise((r) => setImmediate(r));
  return {context, nodes, gets, posts, run: (code) => vm.runInContext(code, context)};
}

test('account page renders passkeys safely, locks last factor, and supports enroll and delete', async () => {
  const p = await loadAccountPage(
    {
      username: '<alice>\u202e',
      role: 'operator',
      has_totp: false,
      credentials: [{id: 1, credential_id_prefix: 'aabbccdd', created_at: '2026-01-01T00:00:00Z'}],
    },
    async (url) => {
      if (url === '/auth/webauthn/stepup/begin') {
        return {ok: true, status: 200, text: async () => JSON.stringify({challenge_id: 'sc-1', options: {publicKey: {challenge: 'AQI', rpId: 'localhost'}}})};
      }
      if (url === '/auth/webauthn/register/begin') {
        return {ok: true, status: 200, text: async () => JSON.stringify({challenge_id: 'rc-1', options: {publicKey: {challenge: 'AwQ', rp: {id: 'localhost'}, user: {id: 'BQU', name: 'alice', displayName: 'alice'}}}})};
      }
      if (url === '/auth/webauthn/register/finish') {
        return {ok: true, status: 200, text: async () => JSON.stringify({registered: true})};
      }
      if (url === '/auth/webauthn/credentials/1/delete') {
        return {ok: true, status: 200, text: async () => JSON.stringify({deleted: true, id: 1})};
      }
      return {ok: false, status: 500, text: async () => '{}'};
    },
  );

  assert.equal(p.gets[0], '/auth/webauthn/credentials');
  assert.equal(p.nodes.get('account-username').textContent, '<alice>\\u{202e}');
  assert.match(p.nodes.get('passkey-list').textContent, /Last factor/);
  const removeBtn = p.nodes.get('passkey-list').children[0].children.find((n) => n.tag === 'button');
  assert.equal(removeBtn.disabled, true);
  assert.equal(p.nodes.get('enroll-with-passkey').hidden, false);

  // Enroll a second passkey using existing passkey step-up.
  p.context.accountData = {
    username: 'alice',
    role: 'operator',
    has_totp: true,
    credentials: [
      {id: 1, credential_id_prefix: 'aabbccdd', created_at: '2026-01-01T00:00:00Z'},
      {id: 2, credential_id_prefix: '11223344', created_at: '2026-01-02T00:00:00Z'},
    ],
  };
  await p.run('registerWithPasskey()');
  assert.equal(p.posts[0].url, '/auth/webauthn/stepup/begin');
  assert.equal(p.posts[1].url, '/auth/webauthn/register/begin');
  assert.equal(p.posts[1].body.step_up_webauthn.challenge_id, 'sc-1');
  assert.equal(p.posts[2].url, '/auth/webauthn/register/finish');
  assert.match(p.nodes.get('status').textContent, /Passkey registered/);

  // Remove passkey #1 using TOTP code; code box clears after answer.
  const row1Btn = p.nodes.get('passkey-list').children[0].children.find((n) => n.tag === 'button');
  assert.equal(row1Btn.disabled, false);
  row1Btn.listeners.click();
  assert.equal(p.nodes.get('delete-panel').hidden, false);
  p.nodes.get('delete-totp').value = '123456';
  await p.run('deleteSelected(false)');
  assert.equal(p.posts[3].url, '/auth/webauthn/credentials/1/delete');
  assert.deepEqual(p.posts[3].body, {step_up_totp: '123456'});
  assert.equal(p.nodes.get('delete-totp').value, '');
  assert.equal(p.nodes.get('delete-panel').hidden, true);
});
