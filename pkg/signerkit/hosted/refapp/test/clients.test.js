'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const assets = process.env.REFAPP_ASSETS || path.join(__dirname, '..', 'assets');
const html = fs.readFileSync(path.join(assets, 'clients.html'), 'utf8');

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

const at = '2026-12-22T10:00:00Z';
const client = (id, extra) => ({id, owner: 'bob', created_at: at, token_at: at, open_requests: 0, ...extra});
const answer = (status, data) => ({ok: status === 200, status, data});
const revokeRoute = (id) => '/ui/clients/' + encodeURIComponent(id) + '/revoke';

async function page(clients, extra) {
  const nodes = new Map();
  for (const [, id, rest] of html.matchAll(/id="([^"]+)"([^>]*)>/g)) {
    const node = new Node();
    node.hidden = / hidden/.test(rest);
    nodes.set(id, node);
  }
  const gets = [];
  const posts = [];
  const context = {
    console,
    location: {pathname: '/clients.html', href: ''},
    document: {
      getElementById(id) {
        assert.ok(nodes.has(id), 'clients.html has no element ' + id);
        return nodes.get(id);
      },
      createElement: (tag) => new Node(tag),
      createTextNode: (t) => { const n = new Node('#text'); n.textContent = t; return n; },
    },
  };
  context.list = answer(200, {clients, viewer_has_passkey: true, ...extra});
  context.answers = [];
  context.fetch = async (url, options) => {
    let result = context.list;
    if (options.method === 'GET') gets.push(url);
    else { posts.push({url, body: JSON.parse(options.body)}); result = context.answers.shift(); }
    return {...result, text: async () => JSON.stringify(result.data)};
  };
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(assets, 'app.js'), 'utf8'), context);
  vm.runInContext(fs.readFileSync(path.join(assets, 'clients.js'), 'utf8'), context);
  await new Promise((r) => setImmediate(r));
  const click = async (id) => { await nodes.get(id).listeners.click(); };
  const button = (row) => {
    const find = (n) => (n.tag === 'button' ? n : n.children.map(find).find(Boolean));
    return find(nodes.get('list').children[row]);
  };
  return {context, nodes, gets, posts, click, button, status: () => nodes.get('status').textContent, run: (code) => vm.runInContext(code, context)};
}

test('the clients page shows every machine as text and offers a revoke only for those that work', async () => {
  const p = await page([
    client('alice', {owner: '', notice: 'alice still uses the first key: \u202e<b>x</b>'}),
    client('<img onerror=bad>', {owner: 'b\u043eb', open_requests: 3, for_agent: true}),
    client('old', {revoked_at: at, revoked_by: 'root\u202e'}),
  ]);
  assert.deepEqual(p.gets, ['/ui/clients']);
  const rows = p.nodes.get('list').children.map((n) => n.textContent);
  assert.equal(rows.length, 3);
  assert.match(rows[0], /^alice/);
  assert.match(rows[0], /no owner/);
  assert.ok(rows[0].includes('first key: \\u{202e}<b>x</b>'));
  assert.ok(rows[1].includes('<img onerror=bad>'));
  assert.ok(rows[1].includes('owner b\\u{43e}b'), rows[1]);
  assert.match(rows[1], /3 open requests/);
  assert.match(rows[1], /for agents · owner/);
  assert.doesNotMatch(rows[0] + rows[2], /for agents/);
  assert.match(rows[1], /key since .*2026/);
  assert.ok(rows[2].includes('by root\\u{202e}'));
  assert.ok(p.button(0) && p.button(1));
  assert.equal(p.button(2), undefined);
  assert.equal(p.nodes.get('revoke-panel').hidden, true);
  for (const text of ['add', 'rotate', 'new key']) assert.ok(!html.toLowerCase().includes('>' + text), text);
});

test('the confirm text names the machine and what ends', async () => {
  const p = await page([client('bob-laptop', {open_requests: 3}), client('one', {open_requests: 1}), client('none'), client('alice', {open_requests: 2, policy_requester: true})]);
  const text = async (row) => { await p.button(row).listeners.click(); return p.nodes.get('revoke-summary').textContent; };
  assert.equal(await text(0), "Revoke bob-laptop? It is locked out at once and its 3 open requests end. Its reads end within 15 minutes on servers with the read lease on; elsewhere, remove its key line there. This can't be undone.");
  assert.equal(p.nodes.get('revoke-panel').hidden, false);
  assert.equal(await text(1), "Revoke one? It is locked out at once and its 1 open request ends. Its reads end within 15 minutes on servers with the read lease on; elsewhere, remove its key line there. This can't be undone.");
  assert.equal(await text(2), "Revoke none? It is locked out at once. Its reads end within 15 minutes on servers with the read lease on; elsewhere, remove its key line there. This can't be undone.");
  assert.equal(await text(3), "Revoke alice? It is locked out at once and its 2 open requests end. Its reads end within 15 minutes on servers with the read lease on; elsewhere, remove its key line there. This can't be undone. Policy requests end for good: only this client can make them.");
  assert.equal(p.posts.length, 0);
});

test('a revoke needs a machine and a code, sends them once and reloads the list', async () => {
  const p = await page([client('a/b c'), client('other')]);
  await p.click('revoke-with-code');
  assert.equal(p.posts.length, 0, 'nothing was chosen');
  await p.button(0).listeners.click();
  await p.click('revoke-with-code');
  assert.equal(p.posts.length, 0, 'no code');
  assert.match(p.status(), /Enter/);
  p.nodes.get('revoke-code').value = ' 123456 ';
  p.context.answers = [answer(200, {id: 'a/b c', revoked: true})];
  p.context.list = answer(200, {clients: [client('a/b c', {revoked_at: at, revoked_by: 'bob'}), client('other')]});
  await Promise.all([p.click('revoke-with-code'), p.click('revoke-with-code')]);
  assert.deepEqual(p.posts, [{url: revokeRoute('a/b c'), body: {step_up_totp: '123456'}}]);
  assert.equal(p.nodes.get('revoke-code').value, '');
  assert.equal(p.nodes.get('revoke-panel').hidden, true);
  assert.equal(p.gets.length, 2);
  assert.equal(p.button(0), undefined);
  assert.match(p.status(), /a\/b c is revoked/);
});

test('choosing another machine or canceling drops the code', async () => {
  const p = await page([client('one'), client('two')]);
  await p.button(0).listeners.click();
  p.nodes.get('revoke-code').value = '123456';
  await p.button(1).listeners.click();
  assert.equal(p.nodes.get('revoke-code').value, '');
  p.nodes.get('revoke-code').value = '123456';
  await p.click('revoke-cancel');
  assert.equal(p.nodes.get('revoke-code').value, '');
  assert.equal(p.nodes.get('revoke-panel').hidden, true);
  await p.run('revokeSelected(false)');
  assert.equal(p.posts.length, 0);
});

test('a passkey stands in for the code, and is offered only to those who have one', async () => {
  const p = await page([client('one')]);
  await p.button(0).listeners.click();
  assert.equal(p.nodes.get('revoke-with-passkey').hidden, false);
  p.run("webauthnStepUp = async () => ({challenge_id: 'c1', response: {id: 'pk'}})");
  p.nodes.get('revoke-code').value = '123456';
  p.context.answers = [answer(200, {id: 'one', revoked: true})];
  await p.click('revoke-with-passkey');
  assert.deepEqual(p.posts, [{url: revokeRoute('one'), body: {step_up_webauthn: {challenge_id: 'c1', response: {id: 'pk'}}}}]);

  const failing = await page([client('one')]);
  await failing.button(0).listeners.click();
  failing.run("webauthnStepUp = async () => { throw new Error('no passkey today'); }");
  await failing.click('revoke-with-passkey');
  assert.equal(failing.posts.length, 0);
  assert.equal(failing.status(), 'no passkey today');
  assert.equal(failing.nodes.get('revoke-with-code').disabled, false);

  const without = await page([client('one')], {viewer_has_passkey: false});
  await without.button(0).listeners.click();
  assert.equal(without.nodes.get('revoke-with-passkey').hidden, true);
});

test('each refusal says what to do, and only an unspent code stays', async () => {
  for (const [status, error, message, open, code, gets] of [
    [401, 'factor step-up required', /fresh code/, true, '', 1],
    [429, 'too many wrong codes; try again later', /^too many wrong codes; try again later$/, true, '', 1],
    [503, 'busy — retry', /busy/, true, '123456', 1],
    [503, 'busy — retry with a fresh code', /fresh code/, true, '', 1],
    [409, 'already_revoked', /already revoked/, false, '', 2],
    [404, 'unknown client', /Unknown/, false, '', 2],
    [403, 'operator or admin role required', /^operator or admin role required$/, false, '', 2],
    [500, 'machine clients', /Could not/, false, '', 2],
  ]) {
    const p = await page([client('one')]);
    await p.button(0).listeners.click();
    p.nodes.get('revoke-code').value = '123456';
    p.context.answers = [answer(status, {error})];
    await p.click('revoke-with-code');
    assert.match(p.status(), message, error);
    assert.equal(p.nodes.get('revoke-panel').hidden, !open, error);
    assert.equal(p.nodes.get('revoke-code').value, code, error);
    assert.equal(p.gets.length, gets, error);
    assert.equal(p.context.location.href, '', error);
  }
  const p = await page([client('one')]);
  await p.button(0).listeners.click();
  p.nodes.get('revoke-code').value = '123456';
  p.context.answers = [answer(401, {error: 'unauthorized'})];
  await p.click('revoke-with-code');
  assert.equal(p.context.location.href, 'login.html');
});

test('an empty list and a failed list say so', async () => {
  assert.match((await page([])).nodes.get('list').textContent, /No machines/);
  const p = await page([client('one')]);
  p.context.list = answer(404, {error: 'this signer has no machine clients'});
  await p.run('loadClients()');
  assert.equal(p.status(), 'this signer has no machine clients');
});

test('every page links the clients page', () => {
  for (const name of fs.readdirSync(assets).filter((n) => n.endsWith('.html') && !['index.html', 'login.html'].includes(n))) {
    const nav = fs.readFileSync(path.join(assets, name), 'utf8').match(/<nav>.*<\/nav>/)[0];
    assert.match(nav, /<a (class="active" )?href="clients.html">Clients<\/a>/, name);
  }
});
