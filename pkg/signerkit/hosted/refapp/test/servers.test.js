'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const assets = process.env.REFAPP_ASSETS || path.join(__dirname, '..', 'assets');
const html = fs.readFileSync(path.join(assets, 'servers.html'), 'utf8');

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
const server = (name, extra) => ({name, account: 'deploy', read_only: false, host: '203.0.113.7', port: 22, fingerprints: ['SHA256:' + name], enrolled_by: 'bob', enrolled_at: at, ...extra});
const answer = (status, data) => ({ok: status === 200, status, data});
const removeRoute = (name) => '/ui/servers/' + encodeURIComponent(name) + '/remove';

async function page(servers, extra) {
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
    location: {pathname: '/servers.html', href: ''},
    document: {
      getElementById(id) {
        assert.ok(nodes.has(id), 'servers.html has no element ' + id);
        return nodes.get(id);
      },
      createElement: (tag) => new Node(tag),
      createTextNode: (t) => { const n = new Node('#text'); n.textContent = t; return n; },
    },
  };
  context.list = answer(200, {checks: true, revision: 7, step_up: true, servers, viewer_has_passkey: true, ...extra});
  context.answers = [];
  context.fetch = async (url, options) => {
    let result = context.list;
    if (options.method === 'GET') gets.push(url);
    else { posts.push({url, body: JSON.parse(options.body)}); result = context.answers.shift(); }
    return {...result, text: async () => JSON.stringify(result.data)};
  };
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(assets, 'app.js'), 'utf8'), context);
  vm.runInContext(fs.readFileSync(path.join(assets, 'servers.js'), 'utf8'), context);
  await new Promise((r) => setImmediate(r));
  const click = async (id) => { await nodes.get(id).listeners.click(); };
  const choose = async (row) => {
    const find = (n) => (n.tag === 'button' ? n : n.children.map(find).find(Boolean));
    await find(nodes.get('list').children[row]).listeners.click();
  };
  const text = (id) => nodes.get(id).textContent;
  return {context, nodes, gets, posts, click, choose, text, run: (code) => vm.runInContext(code, context)};
}

test('the servers page shows every entry as text, and whether names are checked', async () => {
  const p = await page([
    server('web-1', {fingerprints: ['SHA256:one', 'SHA256:two'], read_only: true}),
    server('<img onerror=bad>', {account: '<b>x</b>', host: 'h\u202eost', enrolled_by: 'r\u043eot'}),
  ]);
  assert.deepEqual(p.gets, ['/ui/servers']);
  const rows = p.nodes.get('list').children.map((n) => n.textContent);
  assert.equal(rows.length, 2);
  for (const part of ['web-1', 'deploy@203.0.113.7:22 · read-only', 'SHA256:one', 'SHA256:two', 'enrolled by bob', '2026']) assert.ok(rows[0].includes(part), part);
  assert.ok(rows[1].includes('<img onerror=bad>') && rows[1].includes('<b>x</b>@h\\u{202e}ost:22') && rows[1].includes('by r\\u{43e}ot'), rows[1]);
  assert.ok(!rows[1].includes('read-only'));
  assert.equal(p.text('checks'), 'Server names are checked: only these servers get signatures.');
  assert.equal(p.nodes.get('remove-panel').hidden, true);
  assert.match((await page([], {checks: false})).text('checks'), /NOT checked/);
  assert.match((await page([])).text('list'), /No servers/);
});

test('the panel names the server and warns what a removal does', async () => {
  const p = await page([server('web-1')]);
  await p.choose(0);
  assert.equal(p.nodes.get('remove-panel').hidden, false);
  assert.equal(p.text('remove-summary'), 'Remove web-1 (deploy@203.0.113.7:22)?');
  assert.equal(p.text('remove-effect'), 'Its open requests and grants end within a second or so. It gets no more signatures, except to remove its gate. It gets no more read leases.');
  const panel = html.slice(html.indexOf('id="remove-panel"'), html.indexOf('id="list"'));
  assert.ok(panel.includes('id="remove-effect"'));
  assert.ok(panel.includes('If you enroll it again, the card says NEW, not DIFFERENT HOST KEY: check its host keys.'));
  assert.equal(p.posts.length, 0);
});

test('while names are not checked, the panel and the result say that a removal ends only the read leases', async () => {
  const p = await page([server('web-1')], {checks: false});
  await p.choose(0);
  assert.equal(p.text('remove-effect'), 'Server names are not checked, so its open requests and approvals stay, and it still gets signatures once a person approves. It gets no more read leases. Deny or revoke them on the Pending page.');
  p.nodes.get('remove-code').value = '123456';
  p.context.answers = [answer(200, {name: 'web-1', removed: true})];
  await p.click('remove-server');
  assert.equal(p.text('status'), 'web-1 is removed. Server names are not checked, so its open requests and approvals stay, and it still gets signatures once a person approves. It gets no more read leases.');
});

test('the panel names the other accounts of the same machine that stay listed', async () => {
  const shared = {fingerprints: ['SHA256:old', 'SHA256:same']};
  const servers = [server('web-1', shared), server('web-1-root', {account: 'root', fingerprints: ['SHA256:same']}), server('web-2')];
  const p = await page(servers);
  await p.choose(0);
  const one = 'web-1-root (root) is the same machine and stays on the list, so signatures that name no account still work for web-1.';
  assert.equal(p.text('remove-effect'), 'Its open requests and grants end within a second or so. It gets no more signatures that name its account, except to remove its gate. It gets no more read leases. ' + one);
  await p.choose(2);
  assert.ok(!p.text('remove-effect').includes('same machine'), p.text('remove-effect'));
  const off = await page(servers, {checks: false});
  await off.choose(0);
  assert.ok(off.text('remove-effect').startsWith('Server names are not checked') && off.text('remove-effect').endsWith(one), off.text('remove-effect'));
  const three = await page([...servers, server('ci\u202e', {account: 'c\u0456', ...shared})]);
  await three.choose(0);
  assert.ok(three.text('remove-effect').endsWith('web-1-root (root), ci\\u{202e} (c\\u{456}) are the same machine and stay on the list, so signatures that name no account still work for web-1.'), three.text('remove-effect'));
});

test('a removal sends the revision of the page and a code, once, and reloads the list', async () => {
  const p = await page([server('a/b'), server('other')]);
  await p.click('remove-server');
  assert.equal(p.posts.length, 0, 'nothing was chosen');
  await p.choose(0);
  await p.click('remove-server');
  assert.equal(p.posts.length, 0, 'no code');
  assert.match(p.text('status'), /Enter/);
  p.nodes.get('remove-code').value = ' 123456 ';
  p.context.answers = [answer(200, {name: 'a/b', removed: true})];
  p.context.list = answer(200, {checks: true, revision: 8, step_up: true, servers: [server('other')]});
  await Promise.all([p.click('remove-server'), p.click('remove-server')]);
  assert.deepEqual(p.posts, [{url: removeRoute('a/b'), body: {revision: 7, step_up_totp: '123456'}}]);
  assert.equal(p.nodes.get('remove-code').value, '');
  assert.equal(p.nodes.get('remove-panel').hidden, true);
  assert.equal(p.gets.length, 2);
  assert.equal(p.nodes.get('list').children.length, 1);
  assert.match(p.text('status'), /^a\/b is removed\. Its open approvals end within a second or so\.$/);
  await p.choose(0);
  p.nodes.get('remove-code').value = '654321';
  p.context.answers = [answer(200, {})];
  await p.click('remove-server');
  assert.equal(p.posts[1].body.revision, 8);
});

test('choosing another server or canceling drops the code', async () => {
  const p = await page([server('one'), server('two')]);
  await p.choose(0);
  p.nodes.get('remove-code').value = '123456';
  await p.choose(1);
  assert.equal(p.nodes.get('remove-code').value, '');
  p.nodes.get('remove-code').value = '123456';
  await p.click('remove-cancel');
  assert.equal(p.nodes.get('remove-code').value, '');
  await p.run('removeSelected(false)');
  assert.equal(p.posts.length, 0);
});

test('a passkey stands in for the code, and neither is asked for without step-up', async () => {
  const p = await page([server('one')]);
  await p.choose(0);
  assert.equal(p.nodes.get('remove-with-passkey').hidden, false);
  p.run("webauthnStepUp = async () => ({challenge_id: 'c1', response: {id: 'pk'}})");
  p.nodes.get('remove-code').value = '123456';
  p.context.answers = [answer(200, {})];
  await p.click('remove-with-passkey');
  assert.deepEqual(p.posts, [{url: removeRoute('one'), body: {revision: 7, step_up_webauthn: {challenge_id: 'c1', response: {id: 'pk'}}}}]);

  const without = await page([server('one')], {viewer_has_passkey: false});
  await without.choose(0);
  assert.equal(without.nodes.get('remove-with-passkey').hidden, true);

  const off = await page([server('one')], {step_up: false});
  await off.choose(0);
  assert.equal(off.nodes.get('remove-code-row').hidden, true);
  assert.equal(off.nodes.get('remove-with-passkey').hidden, true);
  off.context.answers = [answer(200, {})];
  await off.click('remove-server');
  assert.deepEqual(off.posts, [{url: removeRoute('one'), body: {revision: 7}}]);
});

test('each refusal says what to do, and only an unspent code stays', async () => {
  for (const [status, error, message, open, code, gets] of [
    [401, 'factor step-up required', /fresh code/, true, '', 1],
    [429, 'too many wrong codes; try again later', /^too many wrong codes; try again later$/, true, '', 1],
    [503, 'busy — retry', /busy/, true, '123456', 1],
    [503, 'busy — retry with a fresh code', /fresh code/, true, '', 1],
    [409, 'view changed', /nothing was removed/, false, '', 2],
    [404, 'unknown server', /not on the list/, false, '', 2],
    [403, 'operator or admin role required', /^operator or admin role required$/, false, '', 2],
    [500, 'server list', /Could not/, false, '', 2],
  ]) {
    const p = await page([server('one')]);
    await p.choose(0);
    p.nodes.get('remove-code').value = '123456';
    p.context.answers = [answer(status, {error})];
    await p.click('remove-server');
    assert.match(p.text('status'), message, error);
    assert.equal(p.nodes.get('remove-panel').hidden, !open, error);
    assert.equal(p.nodes.get('remove-code').value, code, error);
    assert.equal(p.gets.length, gets, error);
    assert.equal(p.context.location.href, '', error);
  }
  const p = await page([server('one')]);
  await p.choose(0);
  p.nodes.get('remove-code').value = '123456';
  p.context.answers = [answer(401, {error: 'unauthorized'})];
  await p.click('remove-server');
  assert.equal(p.context.location.href, 'login.html');
});

test('a list that cannot be read says why and shows no older one', async () => {
  const p = await page([server('one')]);
  p.context.list = answer(503, {error: "server_list_unusable: the signer can't read its server list"});
  await p.run('loadServers()');
  assert.match(p.text('status'), /^server_list_unusable: /);
  assert.equal(p.text('list') + p.text('checks'), '');
});

test('every page links the servers page', () => {
  for (const name of fs.readdirSync(assets).filter((n) => n.endsWith('.html') && !['index.html', 'login.html'].includes(n))) {
    const nav = fs.readFileSync(path.join(assets, name), 'utf8').match(/<nav>.*<\/nav>/)[0];
    assert.match(nav, /<a (class="active" )?href="servers.html">Servers<\/a>/, name);
  }
});
