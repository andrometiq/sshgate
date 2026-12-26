'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const assets = process.env.REFAPP_ASSETS || path.join(__dirname, '..', 'assets');

function loadApp(overrides) {
  const context = {
    ArrayBuffer,
    Uint8Array,
    atob,
    btoa,
    console,
    document: {getElementById: () => null},
    location: {pathname: '/login.html', href: ''},
    navigator: {},
    ...overrides,
  };
  context.window = context;
  vm.createContext(context);
  const source = fs.readFileSync(path.join(assets, 'app.js'), 'utf8');
  vm.runInContext(source + '\n;globalThis.__test = {b64urlToBuf, bufToB64url, neutralize, webauthnLogin, webauthnStepUp, webauthnRegister};', context);
  return context;
}

test('base64url adapters round-trip arbitrary credential bytes', () => {
  const context = loadApp();
  const input = new Uint8Array([0, 1, 127, 128, 254, 255]);
  const encoded = context.__test.bufToB64url(input.buffer);
  assert.equal(encoded, 'AAF_gP7_');
  assert.deepEqual(Array.from(new Uint8Array(context.__test.b64urlToBuf(encoded))), Array.from(input));
});

test('render neutralization is injective for literal escapes and bidi controls', () => {
  const context = loadApp();
  assert.equal(context.__test.neutralize('\\u{202e}'), '\\\\u{202e}');
  assert.equal(context.__test.neutralize('\u202e'), '\\u{202e}');
  assert.notEqual(context.__test.neutralize('\\u{202e}'), context.__test.neutralize('\u202e'));
});

test('WebAuthn login maps browser buffers and nullable userHandle correctly', async () => {
  const calls = [];
  let publicKeySeen;
  const assertion = {
    id: 'credential-id',
    rawId: new Uint8Array([5, 6]).buffer,
    type: 'public-key',
    response: {
      clientDataJSON: new Uint8Array([7]).buffer,
      authenticatorData: new Uint8Array([8]).buffer,
      signature: new Uint8Array([9]).buffer,
      userHandle: null,
    },
    getClientExtensionResults: () => ({appid: false}),
  };
  const context = loadApp({
    PublicKeyCredential: function PublicKeyCredential() {},
    navigator: {
      credentials: {
        get: async ({publicKey}) => {
          publicKeySeen = publicKey;
          return assertion;
        },
      },
    },
    fetch: async (url, options) => {
      calls.push({url, options});
      if (calls.length === 1) {
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({
            challenge_id: 'challenge-1',
            options: {publicKey: {
              challenge: 'AQI',
              rpId: 'signer.example.com',
              timeout: 60000,
              userVerification: 'required',
              allowCredentials: [{type: 'public-key', id: 'AwQ', transports: ['usb']}],
            }},
          }),
        };
      }
      return {ok: true, status: 200, text: async () => '{}'};
    },
  });

  await context.__test.webauthnLogin('alice');

  assert.deepEqual(Array.from(new Uint8Array(publicKeySeen.challenge)), [1, 2]);
  assert.deepEqual(Array.from(new Uint8Array(publicKeySeen.allowCredentials[0].id)), [3, 4]);
  assert.equal(calls[0].url, '/auth/webauthn/login/begin');
  assert.equal(calls[1].url, '/auth/webauthn/login/finish');
  const finish = JSON.parse(calls[1].options.body);
  assert.equal(finish.challenge_id, 'challenge-1');
  assert.equal(finish.response.rawId, 'BQY');
  assert.equal(finish.response.response.clientDataJSON, 'Bw');
  assert.equal(finish.response.response.userHandle, null);
  assert.deepEqual(finish.response.clientExtensionResults, {appid: false});
});

async function loginPage(answer) {
  const nodes = new Map();
  const posts = [];
  const node = (id) => {
    if (!nodes.has(id)) nodes.set(id, {value: '', textContent: '', className: '', listeners: {}, addEventListener(kind, fn) { this.listeners[kind] = fn; }});
    return nodes.get(id);
  };
  const context = loadApp({
    document: {getElementById: node},
    fetch: async (url, options) => {
      posts.push({url, body: JSON.parse(options.body)});
      return {ok: answer.status === 200, status: answer.status, text: async () => JSON.stringify(answer.data)};
    },
  });
  vm.runInContext(fs.readFileSync(path.join(assets, 'login.js'), 'utf8'), context);
  node('username').value = 'alice';
  node('totp').value = '123456';
  await node('code').listeners.click();
  return {context, node, posts};
}

test('code sign-in shows the 429 text and clears its box after any refusal', async () => {
  for (const [answer, text] of [
    [{status: 429, data: {error: 'too many wrong codes; try again later'}}, 'too many wrong codes; try again later'],
    [{status: 401, data: {error: 'unauthorized'}}, 'Invalid credentials.'],
  ]) {
    const p = await loginPage(answer);
    assert.deepEqual(p.posts, [{url: '/auth/login', body: {username: 'alice', totp_code: '123456'}}]);
    assert.equal(p.node('totp').value, '', 'MUTATION-EFFECT ui-keeps-code');
    assert.equal(p.node('status').textContent, text);
    assert.equal(p.context.location.href, '');
  }
  const signedIn = await loginPage({status: 200, data: {}});
  assert.equal(signedIn.context.location.href, 'pending.html');
});

test('webauthnStepUp and webauthnRegister map creation/assertion buffers cleanly', async () => {
  const calls = [];
  let createSeen;
  let getSeen;
  const context = loadApp({
    location: {pathname: '/account.html', href: ''},
    PublicKeyCredential: function PublicKeyCredential() {},
    navigator: {
      credentials: {
        get: async ({publicKey}) => {
          getSeen = publicKey;
          return {
            id: 'assert-id',
            rawId: new Uint8Array([1, 2]).buffer,
            type: 'public-key',
            response: {
              clientDataJSON: new Uint8Array([3]).buffer,
              authenticatorData: new Uint8Array([4]).buffer,
              signature: new Uint8Array([5]).buffer,
              userHandle: null,
            },
            getClientExtensionResults: () => ({}),
          };
        },
        create: async ({publicKey}) => {
          createSeen = publicKey;
          return {
            id: 'new-cred-id',
            rawId: new Uint8Array([9, 10]).buffer,
            type: 'public-key',
            response: {
              clientDataJSON: new Uint8Array([11]).buffer,
              attestationObject: new Uint8Array([12]).buffer,
            },
            getClientExtensionResults: () => ({credProps: {rk: true}}),
          };
        },
      },
    },
    fetch: async (url, options) => {
      calls.push({url, body: JSON.parse(options.body)});
      if (url === '/auth/webauthn/stepup/begin') {
        return {ok: true, status: 200, text: async () => JSON.stringify({
          challenge_id: 'step-chal-1',
          options: {publicKey: {challenge: 'AQI', rpId: 'localhost', userVerification: 'required', allowCredentials: [{type: 'public-key', id: 'AwQ'}]}},
        })};
      }
      if (url === '/auth/webauthn/register/begin') {
        return {ok: true, status: 200, text: async () => JSON.stringify({
          challenge_id: 'reg-chal-1',
          options: {publicKey: {
            challenge: 'BQU',
            rp: {id: 'localhost', name: 'SSHGate'},
            user: {id: 'Bgc', name: 'alice', displayName: 'alice'},
            pubKeyCredParams: [{type: 'public-key', alg: -7}],
            excludeCredentials: [{type: 'public-key', id: 'CAk'}],
          }},
        })};
      }
      return {ok: true, status: 200, text: async () => JSON.stringify({registered: true})};
    },
  });

  const proof = await context.__test.webauthnStepUp();
  assert.equal(proof.challenge_id, 'step-chal-1');
  assert.equal(proof.response.rawId, 'AQI');
  assert.deepEqual(Array.from(new Uint8Array(getSeen.challenge)), [1, 2]);

  const reg = await context.__test.webauthnRegister({step_up_webauthn: proof});
  assert.equal(reg.registered, true);
  assert.deepEqual(Array.from(new Uint8Array(createSeen.challenge)), [5, 5]);
  assert.deepEqual(Array.from(new Uint8Array(createSeen.user.id)), [6, 7]);
  assert.deepEqual(Array.from(new Uint8Array(createSeen.excludeCredentials[0].id)), [8, 9]);
  assert.equal(calls[1].url, '/auth/webauthn/register/begin');
  assert.equal(calls[2].url, '/auth/webauthn/register/finish');
  assert.equal(calls[2].body.challenge_id, 'reg-chal-1');
  assert.equal(calls[2].body.response.response.attestationObject, 'DA');
});

test('a passkey that was not used is told in words, not in those of the browser', async () => {
  const options = {publicKey: {challenge: 'AA', rp: {}, user: {id: 'AA'}, allowCredentials: []}};
  const answers = (begin, finish) => async (url) => {
    const [status, data] = url.endsWith('/begin') ? begin : finish;
    return {ok: status === 200, status, text: async () => JSON.stringify(data)};
  };
  const begun = [200, {challenge_id: 'c', options}];
  const browser = (name) => {
    const refuse = async () => { throw Object.assign(new Error('See: https://www.w3.org/TR/webauthn-2/'), {name}); };
    return loadApp({PublicKeyCredential: function PublicKeyCredential() {}, navigator: {credentials: {get: refuse, create: refuse}}, fetch: answers(begun)});
  };
  for (const [name, text] of [['NotAllowedError', /^No passkey was used/], ['SecurityError', /own address/], ['OtherError', /w3\.org/]]) {
    for (const ceremony of ['webauthnLogin', 'webauthnStepUp', 'webauthnRegister']) {
      await assert.rejects(browser(name).__test[ceremony]('alice'), {message: text});
    }
  }
  await assert.rejects(browser('InvalidStateError').__test.webauthnRegister(), {message: /already has a passkey/});
  const nobody = loadApp({PublicKeyCredential: function PublicKeyCredential() {}, navigator: {credentials: {}}, fetch: answers([401, {error: 'unauthorized'}])});
  await assert.rejects(nobody.__test.webauthnLogin('alice'), {message: 'No passkey sign-in for this name'});
});
