'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const assets = process.env.REFAPP_ASSETS || path.join(__dirname, '..', 'assets');
class Node {
  constructor(tag = '') { this.tag = tag; this.children = []; this.value = ''; this.hidden = false; this.disabled = false; this.attrs = {}; this.listeners = {}; this._text = ''; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map(n => n.textContent).join(''); }
  set innerHTML(v) { throw new Error('HTML injection: ' + v); }
  setAttribute(k, v) { this.attrs[k] = v; }
  appendChild(n) { this.children.push(n); return n; }
  addEventListener(k, f) { this.listeners[k] = f; }
}
const ok = data => ({ok: true, status: 200, data});
const challenge = {challenge: 'opaque-token', allowed_actions: ['approve', 'deny']};
const detail = (extra = {}) => ({record_handle: 'HANDLE', sub_principal: 'principal', approval_status: 'pending', required_approvals: 2, votes: [], vote_challenge: challenge, review: {requester: 'client sub=principal', submitted_at: '2026-01-01', reason_label: 'Agent reason', reason: '<script>reason</script>', summary: 'summary', items: [{text_label: 'Display-redacted command', text: '[hidden]', sha256: 'abc', notes: ['route']}], assist: {state: 'ready', summary: '<img onerror=bad>', concerns: ['concern'], effects: ['effect']}, approve_label: 'Approve displayed commands'}, ...extra});
async function page(script, data, search = '?h=HANDLE', liveData = null, storageMap = null) {
  const nodes = new Map(); const gets = []; const liveGets = []; const posts = [];
  const store = storageMap || new Map();
  const sessionStorage = {
    getItem: k => (store.has(String(k)) ? store.get(String(k)) : null),
    setItem: (k, v) => { store.set(String(k), String(v)); },
    removeItem: k => { store.delete(String(k)); },
    clear: () => { store.clear(); },
  };
  const timers = [];
  const context = {URLSearchParams, console, sessionStorage, setTimeout: f => timers.push(f), clearTimeout: id => { if (id) timers[id - 1] = null; }, location: {search, pathname: '/' + script, href: ''}, document: {
    getElementById(id) {
      if (!nodes.has(id)) {
        const node = new Node();
        node.hidden = ['step-up', 'detail', 'actions'].includes(id);
        nodes.set(id, node);
      }
      return nodes.get(id);
    },
    createElement: tag => new Node(tag), createTextNode: text => { const n = new Node('#text'); n.textContent = text; return n; },
  }};
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(assets, 'app.js'), 'utf8'), context);
  context.getResult = ok(data); context.liveResult = ok({live: liveData || []}); context.postResult = ok({decision: 'pending'});
  context.fetch = async (url, options) => {
    let result;
    if (options.method === 'GET') {
      if (url === '/ui/live') { liveGets.push(url); result = context.liveResult; }
      else { gets.push(url); result = context.getResult; }
    } else {
      posts.push({url, body: JSON.parse(options.body)}); result = context.postResult;
    }
    return {...result, text: async () => JSON.stringify(result.data)};
  };
  vm.runInContext(fs.readFileSync(path.join(assets, script), 'utf8'), context);
  await new Promise(resolve => setImmediate(resolve));
  return {context, nodes, gets, liveGets, posts, storage: store, timers, run: code => vm.runInContext(code, context)};
}
test('v2 detail renders stored review as text and votes with its challenge', async () => {
  const p = await page('request.js', detail());
  assert.equal(p.gets[0], '/ui/v2/request/HANDLE');
  assert.match(p.nodes.get('integrity').textContent, /<script>reason<\/script>/);
  assert.match(p.nodes.get('integrity').textContent, /<img onerror=bad>/);
  assert.match(p.nodes.get('integrity').textContent, /Display-redacted command/);
  await p.run("vote('approve')");
  assert.deepEqual(p.posts[0], {url: '/ui/v2/request/HANDLE/approve', body: {challenge: 'opaque-token'}});
  assert.equal(p.nodes.get('approve').disabled, true);
});
test('preparing and absent challenges disable approval, including direct calls', async () => {
  for (const token of [null, {challenge: 'deny-only', allowed_actions: ['deny']}]) {
    const p = await page('request.js', detail({vote_challenge: token}));
    assert.equal(p.nodes.get('approve').disabled, true);
    await p.run("vote('approve')"); assert.equal(p.posts.length, 0);
    if (token) { await p.run("vote('deny')"); assert.equal(p.posts[0].body.challenge, 'deny-only'); }
  }
});
test('a page whose request is not ready says so and opens Approve by itself', async () => {
  const early = detail({vote_challenge: {challenge: 'early', allowed_actions: ['deny']}});
  const p = await page('request.js', early);
  assert.equal(p.nodes.get('approve').disabled, true);
  assert.match(p.nodes.get('status').textContent, /You can approve it in a few seconds/);
  assert.equal(p.timers.filter(Boolean).length, 1);
  p.context.getResult = ok(detail());
  await p.timers.at(-1)();
  assert.equal(p.nodes.get('approve').disabled, false);
  assert.equal(p.nodes.get('status').textContent, '');
  assert.equal(p.timers.filter(Boolean).length, 0);
  // Your own machine, an admin's view and a decided request don't wait.
  for (const extra of [{viewer_approval_ignored: true, vote_challenge: {challenge: 'x', allowed_actions: ['deny']}}, {vote_challenge: {challenge: 'x', allowed_actions: null}}, {approval_status: 'denied', vote_challenge: {challenge: 'x', allowed_actions: []}}]) {
    assert.equal((await page('request.js', detail(extra))).timers.length, 0);
  }
});
test('a deny that waits for its proof survives the reload of a page that was not ready', async () => {
  const p = await page('request.js', detail({viewer_has_passkey: true, vote_challenge: {challenge: 'early', allowed_actions: ['deny']}}));
  p.context.postResult = {ok: false, status: 401, data: {error: 'step-up required'}};
  await p.run("vote('deny')");
  assert.equal(p.nodes.get('step-up-passkey').disabled, false);
  p.context.getResult = ok(detail({viewer_has_passkey: true}));
  await p.timers.at(-1)();
  assert.equal(p.nodes.get('step-up-passkey').disabled, false);
  assert.match(p.nodes.get('status').textContent, /Step-up required/);
});
test('a page that is not ready goes on trying after a vote or a failed load', async () => {
  const p = await page('request.js', detail({viewer_has_passkey: true, vote_challenge: {challenge: 'early', allowed_actions: ['deny']}}));
  p.run('submitting = true');
  await p.timers.at(-1)();
  assert.equal(p.gets.length, 1);
  p.run("submitting = false; pendingStepUpAction = {kind: 'vote', decision: 'deny'}");
  p.context.getResult = null; // the network is away
  await p.timers.at(-1)();
  assert.match(p.nodes.get('status').textContent, /Trying again/);
  p.context.getResult = ok(detail({viewer_has_passkey: true}));
  await p.timers.at(-1)();
  assert.equal(p.nodes.get('approve').disabled, false);
  assert.match(p.nodes.get('status').textContent, /Step-up required/);
});
test('the step-up box goes with the decision', async () => {
  const p = await page('request.js', detail());
  p.context.postResult = {ok: false, status: 401, data: {error: 'step-up required'}};
  await p.run("vote('approve')");
  assert.equal(p.nodes.get('step-up').hidden, false);
  p.context.postResult = ok({decision: 'approved'});
  p.context.getResult = ok(detail({approval_status: 'approved'}));
  p.nodes.get('step-up-code').value = '123456';
  await p.run("vote('approve')");
  assert.equal(p.nodes.get('step-up').hidden, true);
});
test('terminal states and pruned detail cannot vote', async () => {
  for (const status of ['approved', 'denied', 'expired', 'canceled', 'error']) {
    const p = await page('request.js', detail({approval_status: status, pruned: true, details: 'details pruned', review: null}));
    assert.equal(p.nodes.get('actions').hidden, true);
    assert.match(p.nodes.get('integrity').textContent, /details pruned/);
    await p.run("vote('deny')"); assert.equal(p.posts.length, 0);
  }
});
test('v1 route, command rendering and step-up still work with challenge', async () => {
  const p = await page('request.js', {status: 'pending', command_details: [{cmd: 'echo ok'}], vote_challenge: challenge}, '?id=r_test');
  assert.equal(p.gets[0], '/ui/request/r_test');
  assert.match(p.nodes.get('integrity').textContent, /echo ok/);
  p.context.postResult = {status: 401, data: {error: 'step-up required'}};
  await p.run("vote('approve')"); assert.equal(p.nodes.get('step-up').hidden, false);
  p.context.document.getElementById('step-up-code').value = '123456'; p.context.postResult = ok({decision: 'approved'});
  await p.run("vote('approve')"); assert.equal(p.posts[1].body.step_up_totp, '123456');
  assert.equal(p.posts[1].body.challenge, 'opaque-token');
});
test('legacy terminal reason hides actions', async () => {
  const p = await page('request.js', {request_id: 'r_test', status: 'denied', terminal_reason: 'canceled', legacy_label: 'Protocol-generated legacy intent (unverified; client supplied no reason)', client_id: 'client', created_at: '2026-01-01T00:00:00Z', resolved_at: '2026-01-01T00:01:00Z', commands: [], command_details: [], required_approvals: 1, tally: {required: 1, approvals: 0, denials: 0, voters: null}, vote_challenge: challenge}, '?id=r_test');
  assert.equal(p.nodes.get('actions').hidden, true);
  assert.match(p.nodes.get('integrity').textContent, /canceled/);
  assert.match(p.nodes.get('integrity').textContent, /Protocol-generated legacy intent/);
});
test('busy messages retain challenge and require a fresh code only when spent', async () => {
  for (const fresh of [false, true]) {
    const p = await page('request.js', detail()); p.context.document.getElementById('step-up-code').value = '123456';
    p.context.postResult = {status: 503, data: {error: fresh ? 'busy — retry with a fresh code' : 'busy — retry'}};
    await p.run("vote('approve')");
    assert.match(p.nodes.get('status').textContent, /signer is busy/);
    assert.equal(p.nodes.get('step-up-code').value, fresh ? '' : '123456');
    assert.equal(p.nodes.get('approve').disabled, false);
  }
});
test('the code box clears after every answer except busy — retry', async () => {
  const answers = [
    [{status: 401, data: {error: 'step-up required'}}, ''],
    [{status: 409, data: {error: 'view changed'}}, ''],
    [{status: 429, data: {error: 'too many wrong codes; try again later'}}, ''],
    [{status: 503, data: {error: 'busy — retry with a fresh code'}}, ''],
    [ok({decision: 'pending'}), ''],
    [{status: 503, data: {error: 'busy — retry'}}, '123456'],
  ];
  for (const [answer, kept] of answers) {
    for (const [search, row] of [['?h=HANDLE', detail()], ['?id=r_test', {status: 'pending', command_details: [{cmd: 'echo ok'}], vote_challenge: challenge}]]) {
      const p = await page('request.js', row, search);
      p.context.document.getElementById('step-up-code').value = '123456';
      p.context.postResult = answer;
      await p.run("vote('approve')");
      assert.equal(p.posts[0].body.step_up_totp, '123456');
      assert.equal(p.nodes.get('step-up-code').value, kept, 'MUTATION-EFFECT ui-keeps-code');
      if (answer.status === 429) {
        assert.equal(p.nodes.get('status').textContent, 'too many wrong codes; try again later');
        assert.equal(p.context.location.href, '');
      }
    }
  }
});
test('stale challenge reloads and a failed reload disables stale actions', async () => {
  const p = await page('request.js', detail());
  p.context.postResult = {status: 409, data: {error: 'view changed'}};
  p.context.getResult = ok(detail({vote_challenge: {...challenge, challenge: 'replacement'}}));
  await p.run("vote('approve')");
  p.context.postResult = ok({decision: 'pending'}); await p.run("vote('deny')");
  assert.equal(p.posts[1].body.challenge, 'replacement');
  const q = await page('request.js', detail()); q.context.postResult = {status: 409, data: {error: 'view changed'}};
  q.context.getResult = {status: 500}; await q.run("vote('approve')");
  assert.equal(q.nodes.get('approve').disabled, true);
});
test('pending pages each plane independently with opaque cursor and no duplicates', async () => {
  for (const moreV1 of [false, true]) {
    const p = await page('pending.js', {pending: [{request_id: 'r_one', legacy_label: 'Protocol-generated legacy intent (unverified; client supplied no reason)'}], has_more: moreV1, next_offset: 50, v2_pending: [detail()], v2_has_more: !moreV1, v2_next_cursor: 'opaque+/='});
    assert.equal(p.nodes.get('list').children.length, 2);
    assert.match(p.nodes.get('list').children[0].textContent, /Protocol-generated legacy intent/);
    assert.equal(p.nodes.get('load-more').hidden, false);
    p.context.getResult = ok({pending: [{request_id: 'r_two'}], has_more: false, v2_pending: [detail({record_handle: 'SECOND'})], v2_has_more: false});
    await p.run('load(false)');
    assert.equal(p.nodes.get('list').children.length, 3);
    assert.equal(p.nodes.get('load-more').hidden, true);
    if (!moreV1) assert.match(p.gets[1], /v2_cursor=opaque%2B%2F%3D/);
    else assert.match(p.gets[1], /offset=50/);
  }
});
test('v2-only pending and audit rows are visible and link by handle', async () => {
  const p = await page('pending.js', {pending: [], v2_pending: [detail()]});
  assert.equal(p.nodes.get('list').children.length, 1);
  assert.equal(p.nodes.get('list').children[0].children[0].attrs.href, 'request.html?h=HANDLE');
  const a = await page('audit.js', {entries: [], v2_entries: [{record_handle: 'HANDLE', sub_principal: 'principal', decision: 'approved', rationale_redacted: '<b>reason</b>', assist_bound: {state: 'ready', revision: 1, digest: 'abc'}, votes: [{operator: 'voter', decision: 'approve'}]}]});
  assert.equal(a.nodes.get('list').children.length, 1);
  assert.match(a.nodes.get('list').textContent, /<b>reason<\/b>/);
  assert.match(a.nodes.get('list').textContent, /abc/);
});
test('stored neutralization survives rendering unchanged, including assist states', async () => {
  for (const state of ['preparing', 'disabled', 'unavailable', 'ready']) {
    const row = detail();
    row.review.reason = 'literal \\u{202e}'; row.review.assist.state = state;
    const p = await page('request.js', row);
    assert.ok(p.nodes.get('integrity').textContent.includes(row.review.reason));
    assert.ok(!p.nodes.get('integrity').textContent.includes('literal \\\\u{202e}'));
    assert.ok(p.nodes.get('integrity').textContent.includes(state));
  }
});
test('concurrent vote clicks submit only once', async () => {
  const p = await page('request.js', detail());
  let release;
  const originalFetch = p.context.fetch;
  p.context.fetch = async (url, options) => {
    if (options.method === 'POST') await new Promise(resolve => { release = resolve; });
    return originalFetch(url, options);
  };
  const first = p.run("vote('approve')");
  await p.run("vote('deny')");
  release(); await first;
  assert.equal(p.posts.length, 1);
});
test('pending refresh resets both tokens and a failed page can be retried', async () => {
  const first = {pending: [], has_more: true, next_offset: 50, v2_pending: [detail()], v2_has_more: true, v2_next_cursor: 'cursor'};
  const p = await page('pending.js', first);
  p.context.getResult = {status: 500}; await p.run('load(false)');
  assert.equal(p.nodes.get('list').children.length, 1);
  p.context.getResult = ok({pending: [{request_id: 'r_next'}], has_more: false, v2_pending: [detail({record_handle: 'NEXT'})], v2_has_more: false});
  await p.run('load(false)');
  assert.equal(p.gets[1], p.gets[2]);
  assert.match(p.gets[2], /offset=50&v2_cursor=cursor/);
  assert.equal(p.nodes.get('list').children.length, 3);
  p.context.getResult = ok(first); await p.run('load(true)');
  assert.equal(p.gets[3], '/ui/pending?offset=0');
  assert.equal(p.nodes.get('list').children.length, 1);
});
test('v2 commands use the whitespace-preserving command display', async () => {
  const row = detail(); row.review.items[0].text = 'echo  two-spaces';
  const p = await page('request.js', row);
  const block = p.nodes.get('integrity').children[0];
  const command = block.children.find(n => n.className === 'cmd');
  assert.equal(command.children.find(n => n.className === 'text').textContent, 'echo  two-spaces');
  assert.match(command.children.find(n => n.className === 'sha').textContent, /abc/);
});
test('concurrent pending clicks fetch and append each page only once', async () => {
  const p = await page('pending.js', {pending: [], v2_pending: [detail()], v2_has_more: true, v2_next_cursor: 'cursor'});
  const releases = [];
  const originalFetch = p.context.fetch;
  p.context.fetch = async (url, options) => {
    await new Promise(resolve => { releases.push(resolve); });
    return originalFetch(url, options);
  };
  p.context.getResult = ok({pending: [], v2_pending: [detail({record_handle: 'NEXT'})], v2_has_more: false});
  const first = p.run('load(false)');
  const second = p.run('load(false)');
  for (const release of releases) release();
  await Promise.all([first, second]);
  assert.equal(releases.length, 1);
  assert.equal(p.gets.length, 2);
  assert.equal(p.nodes.get('list').children.length, 2);
});

for (const subPrincipal of ['', 'local-uid:1000']) {
  const variant = subPrincipal ? 'populated' : 'empty';
  for (const view of ['request', 'pending']) {
    test('v2 ' + view + ' requester includes principal with ' + variant + ' sub-principal', async () => {
      const row = detail({sub_principal: subPrincipal});
      const requester = '<client>\\u{202e}' + (subPrincipal ? ' sub=' + subPrincipal : '');
      row.review.requester = requester;
      const p = await page(view + '.js', view === 'request' ? row : {pending: [], v2_pending: [row]});
      if (view === 'request') assert.equal(p.nodes.get('requester').textContent, requester);
      else assert.equal(p.nodes.get('list').children[0].children[1].textContent, 'from ' + requester + ' · pending');
    });
  }
}

test('v1 redacted command display neutralizes controls in every view', async () => {
  const cmd = 'echo \u202e PASSWORD=[SSHGATE_REDACTED key=12345678]';
  const row = {request_id: 'r_test', status: 'pending', commands: [cmd], command_details: [{cmd}], vote_challenge: challenge};
  for (const script of ['request.js', 'pending.js', 'audit.js']) {
    const data = script === 'request.js' ? row : script === 'pending.js' ? {pending: [row]} : {entries: [row]};
    const p = await page(script, data, '?id=r_test');
    const text = p.nodes.get(script === 'request.js' ? 'integrity' : 'list').textContent;
    assert.ok(text.includes('echo \\u{202e} PASSWORD=[SSHGATE_REDACTED key=12345678]'));
    assert.ok(!text.includes('\u202e'));
  }
});

test('legacy redaction label appears beside only redacted commands in both pages', async () => {
  const label = 'Display-redacted command — signature covers undisplayed original bytes';
  for (const redacted of [false, true]) {
    const row = {request_id: 'r_test', status: 'pending', command_details: [{cmd: '[hidden]', redacted, redacted_label: redacted ? label : ''}], vote_challenge: challenge};
    const p = await page('request.js', row, '?id=r_test');
    const q = await page('pending.js', {pending: [row]});
    for (const node of [p.nodes.get('integrity'), q.nodes.get('list')]) {
      assert.equal(node.textContent.includes(label), redacted);
    }
  }
});

test('legacy display failure disables approval and permits denial', async () => {
  const row = {request_id: 'r_test', status: 'pending', display_failed: true, vote_challenge: challenge};
  const p = await page('request.js', row, '?id=r_test');
  assert.equal(p.nodes.get('approve').disabled, true);
  assert.equal(p.nodes.get('deny').disabled, false);
  assert.match(p.nodes.get('integrity').textContent, /Command display unavailable; approval refused/);
  await p.run("vote('approve')");
  assert.equal(p.posts.length, 0);
  await p.run("vote('deny')");
  assert.equal(p.posts.length, 1);
  assert.equal(p.posts[0].url, '/ui/request/r_test/deny');
  const q = await page('pending.js', {pending: [row]});
  assert.match(q.nodes.get('list').textContent, /Command display unavailable; approval refused/);
});

test('admin cancel arms then posts the reviewed plan hash, and busy keeps the control', async () => {
  const p = await page('request.js', detail({plan_hash: 'PLAN', viewer_can_cancel: true}));
  assert.equal(p.nodes.get('admin-actions').hidden, false);
  await p.run('cancelRequest()');
  assert.equal(p.posts.length, 0);
  assert.equal(p.nodes.get('cancel').textContent, 'Confirm cancel');
  p.context.postResult = {status: 503, data: {error: 'busy — retry'}};
  await p.run('cancelRequest()');
  assert.deepEqual(p.posts[0], {url: '/ui/v2/request/HANDLE/cancel', body: {plan_hash: 'PLAN'}});
  assert.match(p.nodes.get('status').textContent, /signer is busy — tap again/);
  assert.equal(p.nodes.get('admin-actions').hidden, false);
  assert.equal(p.nodes.get('cancel').disabled, false);
  p.context.postResult = ok({approval_status: 'canceled'});
  p.context.getResult = ok(detail({plan_hash: 'PLAN', approval_status: 'canceled'}));
  await p.run('cancelRequest()'); await p.run('cancelRequest()');
  assert.equal(p.posts.length, 2);
  assert.equal(p.nodes.get('status').textContent, 'Canceled.');
  assert.equal(p.nodes.get('admin-actions').hidden, true);
});
test('cancel is hidden without the admin hint and on resolved rows, and v1 posts an empty body', async () => {
  const p = await page('request.js', detail());
  assert.equal(p.nodes.get('admin-actions').hidden, true);
  await p.run('cancelRequest()'); await p.run('cancelRequest()');
  assert.equal(p.posts.length, 0);
  const q = await page('request.js', detail({approval_status: 'denied', viewer_can_cancel: true}));
  assert.equal(q.nodes.get('admin-actions').hidden, true);
  const v1 = await page('request.js', {status: 'pending', vote_challenge: challenge, viewer_can_cancel: true}, '?id=r_test');
  v1.context.postResult = {status: 409, data: {error: 'request already resolved'}};
  await v1.run('cancelRequest()'); await v1.run('cancelRequest()');
  assert.deepEqual(v1.posts[0], {url: '/ui/request/r_test/cancel', body: {}});
  assert.match(v1.nodes.get('status').textContent, /request already resolved/);
});
test('cancel under step-up shows the code box, stays armed and sends the code', async () => {
  for (const [search, row, url, base] of [
    ['?h=HANDLE', detail({plan_hash: 'PLAN', viewer_can_cancel: true}), '/ui/v2/request/HANDLE/cancel', {plan_hash: 'PLAN'}],
    ['?id=r_test', {status: 'pending', vote_challenge: challenge, viewer_can_cancel: true}, '/ui/request/r_test/cancel', {}],
  ]) {
    const p = await page('request.js', row, search);
    p.context.postResult = {status: 401, data: {error: 'step-up required'}};
    await p.run('cancelRequest()'); await p.run('cancelRequest()');
    assert.deepEqual(p.posts[0], {url, body: base});
    assert.equal(p.context.location.href, '', 'MUTATION-EFFECT ui-cancel-redirects');
    assert.equal(p.nodes.get('step-up').hidden, false);
    assert.equal(p.nodes.get('cancel').textContent, 'Confirm cancel', 'MUTATION-EFFECT ui-cancel-disarms');
    assert.equal(p.nodes.get('status').textContent, 'Step-up required: enter your 6-digit code and press Confirm cancel.');
    p.context.document.getElementById('step-up-code').value = '123456';
    p.context.postResult = ok({approval_status: 'canceled'});
    await p.run('cancelRequest()');
    assert.equal(p.posts.length, 2, 'MUTATION-EFFECT ui-cancel-disarms');
    assert.deepEqual(p.posts[1], {url, body: {...base, step_up_totp: '123456'}}, 'MUTATION-EFFECT ui-cancel-no-code');
    assert.equal(p.nodes.get('step-up-code').value, '');
    assert.equal(p.nodes.get('status').textContent, 'Canceled.');
  }
});
test('the cancel code box clears after every answer except busy — retry', async () => {
  const answers = [
    [{status: 401, data: {error: 'step-up required'}}, ''],
    [{status: 409, data: {error: 'request already resolved'}}, ''],
    [{status: 429, data: {error: 'too many wrong codes; try again later'}}, ''],
    [ok({approval_status: 'canceled'}), ''],
    [{status: 503, data: {error: 'busy — retry'}}, '123456'],
  ];
  for (const [answer, kept] of answers) {
    for (const [search, row] of [['?h=HANDLE', detail({plan_hash: 'PLAN', viewer_can_cancel: true})], ['?id=r_test', {status: 'pending', vote_challenge: challenge, viewer_can_cancel: true}]]) {
      const p = await page('request.js', row, search);
      p.context.document.getElementById('step-up-code').value = '123456';
      p.context.postResult = answer;
      await p.run('cancelRequest()'); await p.run('cancelRequest()');
      assert.equal(p.posts[0].body.step_up_totp, '123456', 'MUTATION-EFFECT ui-cancel-no-code');
      assert.equal(p.nodes.get('step-up-code').value, kept, 'MUTATION-EFFECT ui-keeps-code');
      if (answer.status === 429) {
        assert.equal(p.nodes.get('status').textContent, 'too many wrong codes; try again later');
        assert.equal(p.context.location.href, '');
      }
    }
  }
});
test('execution views carry their client-reported or signer-derived label as text', async () => {
  for (const [execution, want] of [
    [{status: 'final', class: 'succeeded', label: 'client-reported'}, 'Execution: final · succeeded (client-reported)'],
    [{status: 'expired_unclaimed', label: 'signer-derived'}, 'Execution: expired_unclaimed (signer-derived)'],
    [{status: '<img src=x onerror=bad>', label: 'client-reported‮'}, 'Execution: <img src=x onerror=bad> (client-reported\\u{202e})'],
  ]) {
    const p = await page('request.js', detail({approval_status: 'approved', execution}));
    assert.ok(p.nodes.get('integrity').textContent.includes(want), p.nodes.get('integrity').textContent);
  }
  const none = await page('request.js', detail());
  assert.ok(!none.nodes.get('integrity').textContent.includes('Execution:'));
  assert.ok(!none.nodes.get('integrity').textContent.includes('Legacy v1 request'));
});

test('hosted deny-all is admin-only, previews snapshot as text, handles step-up and code clearing', async () => {
  const op = await page('pending.js', {pending: [], v2_pending: [detail()], viewer_can_cancel: false});
  assert.equal(op.nodes.get('deny-all-actions').hidden, true);
  await op.run('openDenyAll()');
  assert.equal(op.posts.length, 0);

  const p = await page('pending.js', {pending: [], v2_pending: [detail()], viewer_can_cancel: true});
  assert.equal(p.nodes.get('deny-all-actions').hidden, false);
  p.context.postResult = ok({
    snapshot_id: 'snap-1',
    challenge: 'chal-1',
    expires_at: '2026-01-01T00:05:00Z',
    v1_pending_count: 2,
    items: [{handle: 'HANDLE', request_id: 'req-1', plan_hash: 'PLAN', kind: 'command_job', requester: 'client\\u{202e}', created_at: '2026-01-01T00:00:00Z', expires_at: '2026-01-01T00:10:00Z', commands: ['<script>rm -rf /</script>']}],
  });
  await p.run('openDenyAll()');
  assert.deepEqual(p.posts[0], {url: '/ui/v2/deny-all/snapshot', body: {}});
  assert.equal(p.nodes.get('deny-all-panel').hidden, false);
  assert.equal(p.nodes.get('deny-all-v1-warning').hidden, false);
  assert.match(p.nodes.get('deny-all-v1-warning').textContent, /2 legacy v1 requests/);
  assert.match(p.nodes.get('deny-all-items').textContent, /<script>rm -rf \/<\/script>/);

  // 401 step-up required keeps snapshot armed and shows step-up box without redirecting.
  p.context.postResult = {status: 401, data: {error: 'step-up required'}};
  await p.run('confirmDenyAll()');
  assert.equal(p.context.location.href, '');
  assert.equal(p.nodes.get('deny-all-step-up').hidden, false);
  assert.equal(p.nodes.get('deny-all-panel').hidden, false);

  // 503 busy — retry preserves code; any other answer clears it.
  p.context.document.getElementById('deny-all-step-up-code').value = '654321';
  p.context.postResult = {status: 503, data: {error: 'busy — retry'}};
  await p.run('confirmDenyAll()');
  assert.equal(p.nodes.get('deny-all-step-up-code').value, '654321');

  p.context.postResult = ok({canceled: 1, not_attempted: 0, unknown: 0, results: [{handle: 'HANDLE', request_id: 'req-1', outcome: 'canceled'}]});
  p.context.getResult = ok({pending: [], v2_pending: [], viewer_can_cancel: true});
  await p.run('confirmDenyAll()');
  assert.deepEqual(p.posts[3], {url: '/ui/v2/deny-all/confirm', body: {snapshot_id: 'snap-1', challenge: 'chal-1', step_up_totp: '654321'}});
  assert.equal(p.nodes.get('deny-all-step-up-code').value, '');
  assert.equal(p.nodes.get('deny-all-panel').hidden, true);
  assert.match(p.nodes.get('status').textContent, /Canceled 1/);
});

test('request and deny-all support passkey step-up when viewer_has_passkey is true', async () => {
  const p = await page('request.js', detail({viewer_has_passkey: true}));
  assert.equal(p.nodes.get('step-up-passkey-row').hidden, false);
  p.context.postResult = {status: 401, data: {error: 'step-up required'}};
  await p.run("vote('approve')");
  assert.equal(p.nodes.get('step-up').hidden, false);
  assert.equal(p.nodes.get('step-up-passkey').disabled, false);
  assert.match(p.nodes.get('status').textContent, /or verify with a passkey/);

  const proof = {challenge_id: 'pk-chal', response: {id: 'c1'}};
  p.context.webauthnStepUp = async () => proof;
  p.context.postResult = {status: 503, data: {error: 'busy — retry with a fresh passkey check'}};
  await p.run('stepUpWithPasskey()');
  assert.deepEqual(p.posts[1], {url: '/ui/v2/request/HANDLE/approve', body: {challenge: 'opaque-token', step_up_webauthn: proof}});
  assert.match(p.nodes.get('status').textContent, /Verify with your passkey again/);

  p.context.postResult = ok({decision: 'approved'});
  await p.run('stepUpWithPasskey()');
  assert.equal(p.posts[2].body.step_up_webauthn.challenge_id, 'pk-chal');
  assert.equal(p.posts[2].body.step_up_totp, undefined);

  // Cancel passkey step-up and fresh-passkey busy message on request.js.
  const c = await page('request.js', detail({plan_hash: 'PLAN', viewer_can_cancel: true, viewer_has_passkey: true}));
  c.context.postResult = {status: 401, data: {error: 'step-up required'}};
  await c.run('cancelRequest()');
  await c.run('cancelRequest()');
  assert.match(c.nodes.get('status').textContent, /or verify with a passkey/);
  c.context.webauthnStepUp = async () => proof;
  c.context.postResult = {status: 503, data: {error: 'busy — retry with a fresh passkey check'}};
  await c.run('stepUpWithPasskey()');
  assert.deepEqual(c.posts[1], {url: '/ui/v2/request/HANDLE/cancel', body: {plan_hash: 'PLAN', step_up_webauthn: proof}});
  assert.match(c.nodes.get('status').textContent, /Verify with your passkey again/);

  // Deny-all passkey step-up and fresh-passkey busy message on pending.js.
  const q = await page('pending.js', {pending: [], v2_pending: [detail()], viewer_can_cancel: true, viewer_has_passkey: true});
  assert.equal(q.nodes.get('deny-all-passkey-row').hidden, false);
  q.context.postResult = ok({snapshot_id: 's2', challenge: 'c2', items: [], v1_pending_count: 0});
  await q.run('openDenyAll()');
  q.context.postResult = {status: 401, data: {error: 'step-up required'}};
  await q.run('confirmDenyAll()');
  assert.match(q.nodes.get('status').textContent, /or verify with a passkey/);
  q.context.webauthnStepUp = async () => proof;
  q.context.postResult = {status: 503, data: {error: 'busy — retry with a fresh passkey check'}};
  await q.run('confirmDenyAllWithPasskey()');
  assert.match(q.nodes.get('status').textContent, /Verify with your passkey again/);
  q.context.postResult = ok({canceled: 1, not_attempted: 0, unknown: 0, results: []});
  q.context.getResult = ok({pending: [], v2_pending: [], viewer_can_cancel: true, viewer_has_passkey: true});
  await q.run('confirmDenyAllWithPasskey()');
  assert.deepEqual(q.posts[3], {url: '/ui/v2/deny-all/confirm', body: {snapshot_id: 's2', challenge: 'c2', step_up_webauthn: proof}});
});

function pickupDetail(ttls = [60], extra = {}) {
  const base = detail({pickup_seconds: 60, ...extra});
  base.review = {
    ...base.review,
    items: ttls.map((ttl, i) => ({
      heading: 'Command ' + (i + 1) + '/' + ttls.length + ' [signed_write] ttl=' + ttl + 's sha256=abcdef0123456789',
      text_label: 'Exact command (no hidden bytes)',
      text: 'systemctl restart app-' + (i + 1),
      sha256: 'abcdef0123456789',
      notes: ['route'],
    })),
  };
  return base;
}

test('pickup v2 records show pickup text in renderV2Review and on approve', async () => {
  const row60 = pickupDetail([60]);
  const req = await page('request.js', row60);
  const want60 = 'Signed when the agent picks it up (within 60 s of approval), then valid 60 s.';
  assert.ok(req.nodes.get('integrity').textContent.includes(want60), 'MUTATION-EFFECT ui-pickup-text-missing');

  const pend = await page('pending.js', {pending: [], v2_pending: [row60]});
  assert.ok(pend.nodes.get('list').textContent.includes(want60), 'MUTATION-EFFECT ui-pickup-text-missing');

  req.context.postResult = ok({decision: 'approved'});
  await req.run("vote('approve')");
  assert.equal(
    req.nodes.get('status').textContent,
    'Approved — will be signed when the agent picks it up (within 60 s).',
  );

  const req300 = await page('request.js', pickupDetail([300]));
  assert.ok(
    req300.nodes.get('integrity').textContent.includes('Signed when the agent picks it up (within 60 s of approval), then valid 300 s.'),
    'MUTATION-EFFECT ui-pickup-text-missing',
  );

  const reqMixed = await page('request.js', pickupDetail([20, 60]));
  assert.ok(
    reqMixed.nodes.get('integrity').textContent.includes('Signed when the agent picks it up (within 60 s of approval), then valid 20–60 s.'),
    'MUTATION-EFFECT ui-pickup-text-missing',
  );

  const reqCapped = await page('request.js', pickupDetail([60], {approval_status: 'approved', validity_cap_seconds: 15}));
  assert.ok(
    reqCapped.nodes.get('integrity').textContent.includes('Signed when the agent picks it up (within 60 s of approval), then valid 15 s.'),
    'MUTATION-EFFECT ui-pickup-text-missing',
  );
  assert.ok(!reqCapped.nodes.get('integrity').textContent.includes('Revoked:'));

  const reqRevoked = await page('request.js', pickupDetail([60], {approval_status: 'approved', revoked_at: '2026-12-22T10:00:30Z'}));
  assert.ok(reqRevoked.nodes.get('integrity').textContent.includes('Revoked: '));

  const xfer = detail({pickup_seconds: 60});
  xfer.review = {
    ...xfer.review,
    items: [{
      heading: 'Secret transfer xfer-1',
      notes: [
        'Signed SEND leg sha256=abcdef0123456789 ttl=300s (signer-built)',
        'Signed RECV leg sha256=1234567890abcdef ttl=300s (signer-built)',
      ],
    }],
  };
  const reqXfer = await page('request.js', xfer);
  assert.ok(
    reqXfer.nodes.get('integrity').textContent.includes('Signed when the agent picks it up (within 60 s of approval), then valid 300 s.'),
    'MUTATION-EFFECT ui-pickup-text-missing',
  );
});

test('an agent\'s request shows the words that the signer sends, and no others', async () => {
  const pickup = 'Asked by an agent that sends the command itself.\nIt is signed only when the agent picks it up, within 15 min of your approval, and then runs once, within 60 s.';
  const outcome = 'Approved. It will be signed when the agent picks it up (within 15 min).';
  const ask = (extra = {}) => pickupDetail([60], {pickup_seconds: 900, pickup_text: pickup, ...extra});
  const req = await page('request.js', ask());
  const pend = await page('pending.js', {pending: [], v2_pending: [ask()]});
  for (const text of [req.nodes.get('integrity').textContent, pend.nodes.get('list').textContent]) {
    assert.ok(text.includes(pickup));
    assert.ok(!text.includes('Signed when the agent'));
  }
  assert.ok(!req.nodes.get('integrity').textContent.includes(outcome));
  req.context.postResult = ok({decision: 'approved'});
  req.context.getResult = ok(ask({approval_status: 'approved', outcome}));
  await req.run("vote('approve')");
  assert.equal(req.nodes.get('status').textContent, outcome);
  assert.ok(req.nodes.get('integrity').textContent.includes(outcome));

  const lapsed = 'Approved, but the agent didn\'t pick it up in time. Nothing was signed.';
  const execution = {status: 'expired_unclaimed', label: 'signer-derived'};
  const late = await page('request.js', ask({approval_status: 'approved', outcome: lapsed, execution}));
  assert.ok(late.nodes.get('integrity').textContent.includes(lapsed));
  assert.ok(!late.nodes.get('integrity').textContent.includes('Execution:'));
  const other = await page('request.js', pickupDetail([60], {approval_status: 'approved', execution}));
  assert.ok(other.nodes.get('integrity').textContent.includes('Execution: expired_unclaimed (signer-derived)'));

  const live = await page('pending.js', {pending: [], v2_pending: []}, '', [{record_handle: 'HANDLE', state: 'awaiting_pickup', time_left_seconds: 760, aliases: ['web-1'], decided_by: 'operator', decided_at: '2026-01-01T00:00:00Z'}]);
  assert.ok(live.nodes.get('live-list').textContent.includes('awaiting pickup · 12 m 40 s left'));
});

const noAccount = 'Not bound to one account: the signature is valid for every account of this server that trusts this signer.';

test('legacy v2 renderV2Review and v1 renderCommand show no pickup text without pickup_seconds', async () => {
  const legacyV2 = detail();
  legacyV2.review.kind = 'command_job';
  legacyV2.review.items = [{
    heading: 'Command 1/1 [signed_write] ttl=60s sha256=abcdef0123456789',
    text_label: 'Exact command (no hidden bytes)',
    text: 'systemctl restart app',
    sha256: 'abcdef0123456789',
    notes: ['route'],
  }];
  const p = await page('request.js', legacyV2);
  const card = p.nodes.get('integrity').children[0];
  assert.equal(card.children[0].textContent, 'Plan SHA-256: —');
  assert.match(card.children[1].textContent, /^Expires: /);
  assert.equal(card.children[2].textContent, noAccount);
  assert.equal(card.children[3].textContent, 'Agent reason');
  assert.ok(!p.nodes.get('integrity').textContent.includes('Signed when the agent picks it up'));
  assert.equal(p.nodes.get('validity-cap-row').hidden, true);
  p.context.postResult = ok({decision: 'approved'});
  await p.run("vote('approve')");
  assert.equal(p.nodes.get('status').textContent, 'Approved — awaiting execution.');

  const v1Row = {
    status: 'pending',
    command_details: [{
      cmd: 'systemctl status sshd',
      sha256: 'deadbeef',
      server: 'srv-1',
      host_key_fp: 'SHA256:fp1',
      ttl_seconds: 60,
    }],
    vote_challenge: challenge,
  };
  const v1 = await page('request.js', v1Row, '?id=r_v1');
  const v1Text = v1.nodes.get('integrity').textContent;
  assert.ok(v1Text.includes('signature valid 60s after approval'));
  assert.ok(!v1Text.includes('Signed when the agent picks it up'));
  assert.equal(v1.nodes.get('validity-cap-row').hidden, true);
  v1.context.postResult = ok({decision: 'approved'});
  await v1.run("vote('approve')");
  assert.equal(v1.nodes.get('status').textContent, 'Approved — signatures minted.');
});

test('only an approval that yields v1 envelopes names the account gap', async () => {
  const withKind = (kind, extra) => { const row = detail(extra); row.review.kind = kind; return row; };
  const count = (text) => text.split(noAccount).length - 1;
  for (const [row, want] of [
    [withKind('command_job'), 1],
    [withKind('transfer'), 1],
    [withKind('standing_grant'), 0],
    [withKind('command_job', {pickup_seconds: 60}), 0],
    [withKind('transfer', {pickup_seconds: 60}), 0],
    [detail({approval_status: 'approved', pruned: true, details: 'details pruned', review: null}), 0],
  ]) {
    const p = await page('request.js', row);
    assert.equal(count(p.nodes.get('integrity').textContent), want);
    const list = await page('pending.js', {pending: [], v2_pending: [row]});
    assert.equal(count(list.nodes.get('list').textContent), want);
  }
  // A gate update or a revoke is always v1: the review's headlines carry the line.
  for (const extra of [{}, {pickup_seconds: 60}]) {
    const row = withKind('command_job', extra);
    row.review.headlines = ['GATE BINARY UPDATE', noAccount];
    const p = await page('request.js', row);
    assert.equal(count(p.nodes.get('integrity').textContent), 1);
  }
  const v1 = await page('request.js', {status: 'pending', command_details: [{cmd: 'a'}, {cmd: 'b'}], vote_challenge: challenge}, '?id=r_v1');
  assert.equal(count(v1.nodes.get('integrity').textContent), 2);
});

test('validity cap select offers only shorter presets on pickup records and posts cap on approve only', async () => {
  const requestHTML = fs.readFileSync(path.join(assets, 'request.html'), 'utf8');
  assert.ok(requestHTML.includes('<label for="validity-cap">Valid for</label>'));
  assert.ok(requestHTML.includes('<select id="validity-cap"></select>'));

  // 60 s pickup write offers Default (60 s), 30 s, 15 s.
  const p60 = await page('request.js', pickupDetail([60]));
  assert.equal(p60.nodes.get('validity-cap-row').hidden, false);
  assert.equal(p60.nodes.get('validity-cap').disabled, false);
  assert.deepEqual(
    p60.nodes.get('validity-cap').children.map(o => [o.attrs.value, o.textContent]),
    [['', 'Default (60 s)'], ['30', '30 s'], ['15', '15 s']],
  );
  // Default selection omits validity_cap_seconds.
  await p60.run("vote('approve')");
  assert.deepEqual(p60.posts[0], {url: '/ui/v2/request/HANDLE/approve', body: {challenge: 'opaque-token'}});

  // Selecting 15 posts validity_cap_seconds: 15 on approve.
  const pCap = await page('request.js', pickupDetail([60]));
  pCap.nodes.get('validity-cap').value = '15';
  await pCap.run("vote('approve')");
  assert.deepEqual(pCap.posts[0], {
    url: '/ui/v2/request/HANDLE/approve',
    body: {challenge: 'opaque-token', validity_cap_seconds: 15},
  });

  // Deny never sends validity_cap_seconds even if a cap is selected.
  const pDeny = await page('request.js', pickupDetail([60]));
  pDeny.nodes.get('validity-cap').value = '15';
  await pDeny.run("vote('deny')");
  assert.deepEqual(pDeny.posts[0], {
    url: '/ui/v2/request/HANDLE/deny',
    body: {challenge: 'opaque-token'},
  });

  // Cap selection survives a 401 step-up required retry (TOTP and passkey).
  const pStep = await page('request.js', pickupDetail([60], {viewer_has_passkey: true}));
  pStep.nodes.get('validity-cap').value = '30';
  pStep.context.postResult = {status: 401, data: {error: 'step-up required'}};
  await pStep.run("vote('approve')");
  assert.equal(pStep.nodes.get('step-up').hidden, false);
  assert.equal(pStep.nodes.get('validity-cap').value, '30');
  pStep.nodes.get('step-up-code').value = '123456';
  pStep.context.postResult = ok({decision: 'approved'});
  await pStep.run("vote('approve')");
  assert.deepEqual(pStep.posts[1], {
    url: '/ui/v2/request/HANDLE/approve',
    body: {challenge: 'opaque-token', validity_cap_seconds: 30, step_up_totp: '123456'},
  });

  // Cap selection also survives a passkey step-up retry.
  const pStepPK = await page('request.js', pickupDetail([60], {viewer_has_passkey: true}));
  pStepPK.nodes.get('validity-cap').value = '15';
  pStepPK.context.postResult = {status: 401, data: {error: 'step-up required'}};
  await pStepPK.run("vote('approve')");
  const pkProof = {challenge_id: 'pk-cap-1', response: {id: 'c1'}};
  pStepPK.context.webauthnStepUp = async () => pkProof;
  pStepPK.context.postResult = ok({decision: 'approved'});
  await pStepPK.run('stepUpWithPasskey()');
  assert.deepEqual(pStepPK.posts[1], {
    url: '/ui/v2/request/HANDLE/approve',
    body: {challenge: 'opaque-token', validity_cap_seconds: 15, step_up_webauthn: pkProof},
  });

  // 300 s pickup update offers all four presets below 300.
  const p300 = await page('request.js', pickupDetail([300]));
  assert.deepEqual(
    p300.nodes.get('validity-cap').children.map(o => o.attrs.value),
    ['', '120', '60', '30', '15'],
  );
  p300.nodes.get('validity-cap').value = '120';
  await p300.run("vote('approve')");
  assert.equal(p300.posts[0].body.validity_cap_seconds, 120);

  // 15 s pickup write has no strictly smaller preset -> select hidden.
  const p15 = await page('request.js', pickupDetail([15]));
  assert.equal(p15.nodes.get('validity-cap-row').hidden, true);

  // Preparing (deny-only) and admin (no actions) hide the select.
  for (const actions of [['deny'], []]) {
    const pHidden = await page('request.js', pickupDetail([60], {vote_challenge: {challenge: 'tok', allowed_actions: actions}}));
    assert.equal(pHidden.nodes.get('validity-cap-row').hidden, true);
  }

  // Legacy v2 never sends validity_cap_seconds even if select value is tampered.
  const pLegacy = await page('request.js', detail());
  assert.equal(pLegacy.nodes.get('validity-cap-row').hidden, true);
  pLegacy.nodes.get('validity-cap').value = '15';
  await pLegacy.run("vote('approve')");
  assert.deepEqual(pLegacy.posts[0], {url: '/ui/v2/request/HANDLE/approve', body: {challenge: 'opaque-token'}});
});

test('pending live approvals list uses text nodes only and refreshes on reload', async () => {
  const pendingHTML = fs.readFileSync(path.join(assets, 'pending.html'), 'utf8');
  for (const needle of ['<h2>Live approvals</h2>', 'id="live-list"', 'id="live-step-up"', 'id="live-step-up-code"']) {
    assert.ok(pendingHTML.includes(needle), 'pending.html missing ' + needle);
  }
  for (const name of ['app.js', 'request.js', 'pending.js']) {
    const src = fs.readFileSync(path.join(assets, name), 'utf8');
    for (const sink of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'createContextualFragment']) {
      assert.ok(!src.includes(sink), name + ' must not contain HTML sink ' + sink);
    }
  }

  const liveItems = [
    {
      record_handle: '0123456789abcdef',
      kind: 'command_job',
      aliases: ['<img onerror=bad>'],
      headline: '<script>alert(1)</script>',
      validity_cap_seconds: 30,
      decided_by: '<b>op-1</b>',
      decided_at: '2026-12-22T10:00:00Z',
      state: 'signed',
      expires_at: '2026-12-22T10:01:05Z',
      time_left_seconds: 65,
      gate_skew_note: true,
    },
    {
      record_handle: 'fedcba9876543210',
      kind: 'command_job',
      aliases: ['srv-2'],
      headline: 'systemctl reload nginx',
      decided_by: 'op-2',
      decided_at: '2026-12-22T10:00:10Z',
      state: 'awaiting_pickup',
      expires_at: '2026-12-22T10:01:10Z',
      time_left_seconds: 45,
      gate_skew_note: false,
    },
    {
      record_handle: 'aaaaaaaaaaaaaaaa',
      kind: 'command_job',
      aliases: ['srv-3'],
      headline: 'echo ok',
      decided_by: 'op-2',
      decided_at: '2026-12-22T10:00:10Z',
      state: 'awaiting_claim',
      expires_at: '2026-12-22T10:01:00Z',
      time_left_seconds: 30,
      gate_skew_note: false,
    },
  ];
  const p = await page('pending.js', {pending: [], v2_pending: [], v2_has_more: true, v2_next_cursor: 'cur'}, '?h=HANDLE', liveItems);
  assert.deepEqual(p.liveGets, ['/ui/live']);

  const liveList = p.nodes.get('live-list');
  assert.equal(liveList.children.length, 3);
  const firstText = liveList.children[0].textContent;
  assert.ok(firstText.includes('0123456789abcdef'));
  assert.ok(firstText.includes('signed · 1 m 5 s left (+30 s gate skew) · cap 30 s'));
  assert.ok(firstText.includes('<img onerror=bad>'));
  assert.ok(firstText.includes('<script>alert(1)</script>'));
  assert.ok(firstText.includes('<b>op-1</b>'));
  assert.equal(liveList.children[0].children[0].attrs.href, 'request.html?h=0123456789abcdef');

  const secondText = liveList.children[1].textContent;
  assert.ok(secondText.includes('awaiting pickup · 45 s left'));
  assert.ok(!secondText.includes('+30 s gate skew'));

  const thirdText = liveList.children[2].textContent;
  assert.ok(thirdText.includes('awaiting claim · 30 s left'));

  // Walk every rendered node in live-list to confirm only safe tags and text-node data.
  const allowedTags = new Set(['article', 'a', 'div', 'button', '#text']);
  function walk(node) {
    if (node.tag) assert.ok(allowedTags.has(node.tag), 'unexpected tag ' + node.tag);
    for (const [k, v] of Object.entries(node.attrs)) {
      assert.ok(['href', 'type'].includes(k), 'unexpected attr ' + k);
      if (k === 'href') assert.match(v, /^request\.html\?h=[A-Za-z0-9%_-]+$/);
    }
    for (const child of node.children) walk(child);
  }
  walk(liveList);

  // Load-more pagination does not re-fetch /ui/live; Refresh does.
  await p.run('load(false)');
  assert.equal(p.liveGets.length, 1);
  p.context.liveResult = ok({live: []});
  await p.run('load(true)');
  assert.equal(p.liveGets.length, 2);
  assert.equal(p.nodes.get('live-list').textContent, 'No live approvals.');
});

test('live revoke handles both section-6 wordings, 401 step-up box, code clearing, and passkeys', async () => {
  const itemA = {
    record_handle: '1111111111111111',
    kind: 'command_job',
    aliases: ['srv-1'],
    headline: 'systemctl restart app',
    decided_by: 'op1',
    decided_at: '2026-12-22T10:00:00Z',
    state: 'awaiting_pickup',
    expires_at: '2026-12-22T10:01:00Z',
    time_left_seconds: 50,
    gate_skew_note: false,
  };
  const itemB = {
    record_handle: '2222222222222222',
    kind: 'command_job',
    aliases: ['srv-2'],
    headline: 'systemctl reload nginx',
    validity_cap_seconds: 15,
    decided_by: 'op1',
    decided_at: '2026-12-22T10:00:00Z',
    state: 'signed',
    expires_at: '2026-12-22T10:00:15Z',
    time_left_seconds: 10,
    gate_skew_note: true,
  };

  // 1. Direct revoke (no step-up): nothing_signed wording + live list reload.
  const p1 = await page('pending.js', {pending: [], v2_pending: []}, '?h=HANDLE', [itemA, itemB]);
  const revokeBtnA = p1.nodes.get('live-list').children[0].children.find(n => n.className === 'actions').children[0];
  p1.context.postResult = ok({record_handle: itemA.record_handle, revoked: true, effect: 'nothing_signed'});
  p1.context.liveResult = ok({live: [itemB]});
  await revokeBtnA.listeners.click();
  assert.deepEqual(p1.posts[0], {url: '/ui/v2/request/1111111111111111/revoke', body: {}});
  assert.equal(p1.nodes.get('status').textContent, 'Revoked. Nothing had been signed — it can no longer run.');
  assert.equal(p1.liveGets.length, 2);
  assert.equal(p1.nodes.get('live-list').children.length, 1);

  // 2. Signed revoke: signer_copy_erased wording with hh:mm:ss and upper-bound N s (15+30=45s and 60+30=90s).
  p1.context.postResult = ok({
    record_handle: itemB.record_handle,
    revoked: true,
    effect: 'signer_copy_erased',
    signed_at: '2026-12-22T10:00:00Z',
    expires_at: '2026-12-22T10:00:15Z',
  });
  p1.context.liveResult = ok({live: []});
  await p1.run("revokeLive('2222222222222222')");
  assert.equal(
    p1.nodes.get('status').textContent,
    'Revoked. Already signed and handed to the agent at 10:00:00; those signatures stop working by 10:00:45 (at most 45 s).',
  );
  assert.equal(p1.nodes.get('live-list').textContent, 'No live approvals.');

  p1.context.postResult = ok({
    record_handle: itemB.record_handle,
    revoked: true,
    effect: 'signer_copy_erased',
    signed_at: '2026-12-22T10:00:00Z',
    expires_at: '2026-12-22T10:01:00Z',
  });
  await p1.run("revokeLive('2222222222222222')");
  assert.equal(
    p1.nodes.get('status').textContent,
    'Revoked. Already signed and handed to the agent at 10:00:00; those signatures stop working by 10:01:30 (at most 90 s).',
  );

  // 3. 401 step-up required opens step-up box without redirecting, preserves code only on busy — retry, then succeeds.
  const p2 = await page('pending.js', {pending: [], v2_pending: [], viewer_has_passkey: true}, '?h=HANDLE', [itemA]);
  assert.equal(p2.nodes.get('live-step-up').hidden, true);
  assert.equal(p2.nodes.get('live-step-up-passkey-row').hidden, false);

  p2.context.postResult = {status: 401, data: {error: 'step-up required'}};
  await p2.run("revokeLive('1111111111111111')");
  assert.equal(p2.context.location.href, '');
  assert.equal(p2.nodes.get('live-step-up').hidden, false);
  assert.match(p2.nodes.get('live-step-up-target').textContent, /1111111111111111/);
  assert.match(p2.nodes.get('status').textContent, /Step-up required.*or verify with a passkey/);

  p2.nodes.get('live-step-up-code').value = '123456';
  p2.context.postResult = {status: 503, data: {error: 'busy — retry'}};
  await p2.nodes.get('live-step-up-confirm').listeners.click();
  assert.equal(p2.nodes.get('live-step-up-code').value, '123456');
  assert.match(p2.nodes.get('status').textContent, /signer is busy/);

  p2.context.postResult = {status: 429, data: {error: 'too many wrong codes; try again later'}};
  await p2.nodes.get('live-step-up-confirm').listeners.click();
  assert.equal(p2.nodes.get('live-step-up-code').value, '');
  assert.equal(p2.context.location.href, '');
  assert.equal(p2.nodes.get('status').textContent, 'too many wrong codes; try again later');

  p2.nodes.get('live-step-up-code').value = '654321';
  p2.context.postResult = ok({record_handle: itemA.record_handle, revoked: true, effect: 'nothing_signed'});
  p2.context.liveResult = ok({live: []});
  await p2.nodes.get('live-step-up-confirm').listeners.click();
  assert.deepEqual(p2.posts[3], {
    url: '/ui/v2/request/1111111111111111/revoke',
    body: {step_up_totp: '654321'},
  });
  assert.equal(p2.nodes.get('live-step-up-code').value, '');
  assert.equal(p2.nodes.get('live-step-up').hidden, true);
  assert.equal(p2.nodes.get('status').textContent, 'Revoked. Nothing had been signed — it can no longer run.');

  // 4. Passkey step-up on live revoke (including fresh-passkey busy), plus 409 not_live and 401 session expired.
  const p3 = await page('pending.js', {pending: [], v2_pending: [], viewer_has_passkey: true}, '?h=HANDLE', [itemB]);
  p3.context.postResult = {status: 401, data: {error: 'step-up required'}};
  await p3.run("revokeLive('2222222222222222')");
  const proof = {challenge_id: 'pk-rev-1', response: {id: 'c1'}};
  p3.context.webauthnStepUp = async () => proof;
  p3.context.postResult = {status: 503, data: {error: 'busy — retry with a fresh passkey check'}};
  await p3.nodes.get('live-step-up-passkey').listeners.click();
  assert.deepEqual(p3.posts[1], {url: '/ui/v2/request/2222222222222222/revoke', body: {step_up_webauthn: proof}});
  assert.equal(p3.nodes.get('live-step-up').hidden, false);
  assert.match(p3.nodes.get('status').textContent, /Verify with your passkey again/);

  p3.context.postResult = ok({
    record_handle: itemB.record_handle,
    revoked: true,
    effect: 'signer_copy_erased',
    signed_at: '2026-12-22T10:00:00Z',
    expires_at: '2026-12-22T10:00:15Z',
  });
  p3.context.liveResult = ok({live: []});
  await p3.nodes.get('live-step-up-passkey').listeners.click();
  assert.equal(p3.nodes.get('live-step-up').hidden, true);
  assert.equal(
    p3.nodes.get('status').textContent,
    'Revoked. Already signed and handed to the agent at 10:00:00; those signatures stop working by 10:00:45 (at most 45 s).',
  );

  // 409 not_live reloads live list and clears step-up.
  p3.context.postResult = {status: 409, data: {error: 'not_live'}};
  await p3.run("revokeLive('2222222222222222')");
  assert.equal(p3.nodes.get('status').textContent, 'This approval is no longer live.');
  assert.equal(p3.nodes.get('live-step-up').hidden, true);

  // 401 unauthorized (expired session) redirects to login.html.
  p3.context.postResult = {status: 401, data: {error: 'unauthorized'}};
  await p3.run("revokeLive('2222222222222222')");
  assert.equal(p3.context.location.href, 'login.html');
});

test('validity cap selection survives 409 view-changed reload, validates option, and clears on decision', async () => {
  // 1. Choosing 15 s before a 409 "view changed" reload keeps 15 s selected on reload,
  // re-tap posts validity_cap_seconds: 15 with the refreshed challenge, and success clears sessionStorage.
  const p = await page('request.js', pickupDetail([60]));
  const select = p.nodes.get('validity-cap');
  select.value = '15';
  if (select.listeners.change) select.listeners.change();
  assert.equal(p.storage.get('sshgate:validity-cap:HANDLE'), '15');

  p.context.postResult = {status: 409, data: {error: 'view changed'}};
  p.context.getResult = ok(pickupDetail([60], {vote_challenge: {...challenge, challenge: 'replacement'}}));
  await p.run("vote('approve')");
  assert.deepEqual(p.posts[0], {
    url: '/ui/v2/request/HANDLE/approve',
    body: {challenge: 'opaque-token', validity_cap_seconds: 15},
  });
  assert.equal(select.value, '15');
  assert.equal(p.storage.get('sshgate:validity-cap:HANDLE'), '15');

  p.context.postResult = ok({decision: 'approved'});
  p.context.getResult = ok(pickupDetail([60], {approval_status: 'approved', viewer_vote: 'approve'}));
  await p.run("vote('approve')");
  assert.deepEqual(p.posts[1], {
    url: '/ui/v2/request/HANDLE/approve',
    body: {challenge: 'replacement', validity_cap_seconds: 15},
  });
  assert.equal(p.storage.has('sshgate:validity-cap:HANDLE'), false);

  // 2. Works even when the caller sets select.value without firing change before tapping Approve.
  const pDirect = await page('request.js', pickupDetail([60]));
  pDirect.nodes.get('validity-cap').value = '30';
  pDirect.context.postResult = {status: 409, data: {error: 'view changed'}};
  pDirect.context.getResult = ok(pickupDetail([60], {vote_challenge: {...challenge, challenge: 'refreshed-2'}}));
  await pDirect.run("vote('approve')");
  assert.equal(pDirect.nodes.get('validity-cap').value, '30');
  pDirect.context.postResult = ok({decision: 'pending'});
  await pDirect.run("vote('approve')");
  assert.deepEqual(pDirect.posts[1], {
    url: '/ui/v2/request/HANDLE/approve',
    body: {challenge: 'refreshed-2', validity_cap_seconds: 30},
  });
  assert.equal(pDirect.storage.has('sshgate:validity-cap:HANDLE'), false);

  // 3. Only restore if the saved option still exists after reload.
  const pMissing = await page('request.js', pickupDetail([300]));
  pMissing.nodes.get('validity-cap').value = '120';
  pMissing.context.postResult = {status: 409, data: {error: 'view changed'}};
  pMissing.context.getResult = ok(pickupDetail([60], {vote_challenge: {...challenge, challenge: 'narrower'}}));
  await pMissing.run("vote('approve')");
  assert.equal(pMissing.nodes.get('validity-cap').value, '');
  assert.equal(pMissing.storage.has('sshgate:validity-cap:HANDLE'), false);
  pMissing.context.postResult = ok({decision: 'approved'});
  await pMissing.run("vote('approve')");
  assert.deepEqual(pMissing.posts[1], {
    url: '/ui/v2/request/HANDLE/approve',
    body: {challenge: 'narrower'},
  });

  // 4. Saved cap is keyed by request id so another request does not inherit it.
  const shared = new Map();
  const pA = await page('request.js', pickupDetail([60], {record_handle: 'REQ_A'}), '?h=REQ_A', null, shared);
  pA.nodes.get('validity-cap').value = '15';
  if (pA.nodes.get('validity-cap').listeners.change) pA.nodes.get('validity-cap').listeners.change();
  const pB = await page('request.js', pickupDetail([60], {record_handle: 'REQ_B'}), '?h=REQ_B', null, shared);
  assert.equal(pB.nodes.get('validity-cap').value, '');
  assert.equal(shared.get('sshgate:validity-cap:REQ_A'), '15');

  // 5. Resetting to Default clears storage; successful Deny also clears storage.
  pA.nodes.get('validity-cap').value = '';
  if (pA.nodes.get('validity-cap').listeners.change) pA.nodes.get('validity-cap').listeners.change();
  assert.equal(shared.has('sshgate:validity-cap:REQ_A'), false);

  const pDeny = await page('request.js', pickupDetail([60]));
  pDeny.nodes.get('validity-cap').value = '15';
  if (pDeny.nodes.get('validity-cap').listeners.change) pDeny.nodes.get('validity-cap').listeners.change();
  assert.equal(pDeny.storage.get('sshgate:validity-cap:HANDLE'), '15');
  pDeny.context.postResult = ok({decision: 'denied'});
  pDeny.context.getResult = ok(pickupDetail([60], {approval_status: 'denied', viewer_vote: 'deny'}));
  await pDeny.run("vote('deny')");
  assert.equal(pDeny.storage.has('sshgate:validity-cap:HANDLE'), false);
});

test('the owner of the machine can deny but not approve, and is told why', async () => {
  const v1 = {status: 'pending', command_details: [{cmd: 'echo ok'}], vote_challenge: challenge};
  for (const [search, row] of [['?h=HANDLE', detail()], ['?id=r_test', v1]]) {
    const p = await page('request.js', {...row, viewer_approval_ignored: true}, search);
    assert.equal(p.nodes.get('approve').disabled, true);
    assert.equal(p.nodes.get('deny').disabled, false);
    const hint = p.nodes.get('own-machine');
    assert.equal(hint.hidden, false);
    assert.equal(hint.textContent, 'This is your own machine. Another operator must approve; you can deny.');
    await p.run("vote('approve')");
    assert.equal(p.posts.length, 0);
    await p.run("vote('deny')");
    assert.equal(p.posts.length, 1);

    const other = await page('request.js', row, search);
    assert.equal(other.nodes.get('approve').disabled, false);
    assert.equal(other.nodes.get('own-machine').hidden, true);
  }
  // Nothing is left to say once the request is decided.
  const done = await page('request.js', detail({approval_status: 'approved', viewer_approval_ignored: true}));
  assert.equal(done.nodes.get('own-machine').hidden, true);
  assert.ok(fs.readFileSync(path.join(assets, 'request.html'), 'utf8').includes('id="own-machine"'));
});

test('live approvals and v2 audit rows name the machine that asked', async () => {
  const live = [{record_handle: '0123456789abcdef', requester: 'bobs-laptop', aliases: ['srv'], decided_by: 'op-1', decided_at: '2026-12-22T10:00:00Z', state: 'signed', time_left_seconds: 5}];
  const p = await page('pending.js', {pending: [], v2_pending: []}, '', live);
  assert.match(p.nodes.get('live-list').textContent, /from bobs-laptop · approved by op-1/);
  const a = await page('audit.js', {entries: [], v2_entries: [{record_handle: 'HANDLE', client_id: 'bobs-laptop', sub_principal: '', decision: 'approved', assist_bound: {}, votes: []}]});
  assert.match(a.nodes.get('list').textContent, /from bobs-laptop/);
});
test('an audit row says what an approved enrollment came to', async () => {
  const row = (enrollment) => ({record_handle: 'HANDLE', client_id: 'laptop', sub_principal: '', decision: 'approved', assist_bound: {}, votes: [], enrollment});
  for (const [enrollment, want] of [
    [{state: 'applied'}, 'Approved, and the signer\'s list was changed.'],
    [{state: 'failed', reason: 'list_changed'}, 'Approved, but NOTHING was enrolled: the list changed after this request was made. Ask again.'],
    [undefined, 'approved'],
  ]) {
    const a = await page('audit.js', {entries: [], v2_entries: [row(enrollment)]});
    const lines = a.nodes.get('list').children[0].children.map((n) => n.textContent);
    assert.equal(lines[2], want);
  }
});
test('an audit row says that an approval was revoked', async () => {
  const row = {record_handle: 'HANDLE', client_id: 'laptop', sub_principal: '', decision: 'approved', assist_bound: {}, votes: []};
  const a = await page('audit.js', {entries: [], v2_entries: [{...row, revoked_at: '2026-12-22T10:00:00Z'}, row]});
  const [revoked, plain] = a.nodes.get('list').children.map((n) => n.textContent);
  assert.match(revoked, /Revoked: /);
  assert.doesNotMatch(plain, /Revoked/);
});
test('the closing comes after everything of the model, as text', async () => {
  const review = {requester: 'client', headlines: ['HEAD'], items: [], assist: {state: 'ready', summary: 'model summary', concerns: ['a concern'], effects: ['first effect', 'last effect: ENROLL 9 SERVERS']},
    closing: ["ENROLL 1 SERVER on your signer's list:", 'HOST KEYS CHANGED: <img onerror=bad>'], approve_label: 'CHECK THE WARNINGS'};
  const p = await page('request.js', detail({review}));
  const text = p.nodes.get('integrity').textContent;
  assert.ok(text.endsWith("Effect: last effect: ENROLL 9 SERVERSFrom the signerENROLL 1 SERVER on your signer's list:HOST KEYS CHANGED: <img onerror=bad>"), 'MUTATION-EFFECT closing-not-last: ' + text);
  assert.equal(p.nodes.get('approve').textContent, 'CHECK THE WARNINGS');
  // A plan without a closing gets no empty heading.
  assert.ok(!(await page('request.js', detail())).nodes.get('integrity').textContent.includes('From the signer'));
});
test('the verdict and its places come before the words of the model', async () => {
  const review = {requester: 'client', items: [], assist: {state: 'ready', verdict: ["Reason and commands DON'T MATCH: see command 2.", 'It did not see the hidden parts.'],
    where: ['│ Command 2: <b>wget</b>\n│ Downloads a program.', 'The AI names no exact place.\n│ Another one.'], summary: 'model summary'}};
  const lines = (await page('request.js', detail({review}))).nodes.get('integrity').children[0].children.map((n) => n.textContent);
  assert.deepEqual(lines.slice(lines.indexOf('AI advice (written by a model; it can be wrong)') + 1), ['ready', "Reason and commands DON'T MATCH: see command 2.", 'It did not see the hidden parts.',
    'Where:', '│ Command 2: <b>wget</b>', '│ Downloads a program.', 'The AI names no exact place.', '│ Another one.', 'Summary: model summary'], 'MUTATION-EFFECT places-not-on-the-page');
});
test('a vote on an enrollment shows its outcome, never the approval alone', async () => {
  for (const [enrollment, message, kind] of [
    [{state: 'applied', at: '2026-01-01T00:00:00Z'}, /list was changed/, 'ok'],
    [{state: 'failed', reason: 'list_changed', at: '2026-01-01T00:00:00Z'}, /NOTHING was enrolled: the list changed/, 'error'],
    [{state: 'failed', reason: 'write_failed', at: '2026-01-01T00:00:00Z'}, /NOTHING was enrolled/, 'error'],
  ]) {
    const p = await page('request.js', detail());
    p.context.postResult = ok({decision: 'approved', enrollment});
    p.context.getResult = ok(detail({approval_status: 'approved', vote_challenge: null, enrollment}));
    await p.run("vote('approve')");
    assert.match(p.nodes.get('status').textContent, message);
    assert.equal(p.nodes.get('status').className, 'status ' + kind);
    // The same after a reload, and for whoever else opens the page.
    const later = await page('request.js', detail({approval_status: 'approved', vote_challenge: null, enrollment}));
    assert.match(later.nodes.get('status').textContent, message);
    assert.match(later.nodes.get('integrity').textContent, message);
    // The vote's own answer is enough if the reload fails.
    const failed = await page('request.js', detail());
    failed.context.postResult = ok({decision: 'approved', enrollment});
    failed.context.getResult = {status: 500, data: null};
    await failed.run("vote('approve')");
    assert.match(failed.nodes.get('status').textContent, message);
  }
});
