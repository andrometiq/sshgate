'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const assets = process.env.REFAPP_ASSETS || path.join(__dirname, '..', 'assets');
class Node {
  constructor() { this.children = []; this.value = ''; this.hidden = false; this.disabled = false; this.attrs = {}; this.listeners = {}; this._text = ''; }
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
async function page(script, data, search = '?h=HANDLE') {
  const nodes = new Map(); const gets = []; const posts = [];
  const context = {URLSearchParams, console, location: {search, pathname: '/' + script, href: ''}, document: {
    getElementById(id) {
      if (!nodes.has(id)) {
        const node = new Node();
        node.hidden = ['step-up', 'detail', 'actions'].includes(id);
        nodes.set(id, node);
      }
      return nodes.get(id);
    },
    createElement: () => new Node(), createTextNode: text => { const n = new Node(); n.textContent = text; return n; },
  }};
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(assets, 'app.js'), 'utf8'), context);
  context.getResult = ok(data); context.postResult = ok({decision: 'pending'});
  context.fetch = async (url, options) => {
    let result;
    if (options.method === 'GET') { gets.push(url); result = context.getResult; }
    else { posts.push({url, body: JSON.parse(options.body)}); result = context.postResult; }
    return {...result, text: async () => JSON.stringify(result.data)};
  };
  vm.runInContext(fs.readFileSync(path.join(assets, script), 'utf8'), context);
  await new Promise(resolve => setImmediate(resolve));
  return {context, nodes, gets, posts, run: code => vm.runInContext(code, context)};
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
