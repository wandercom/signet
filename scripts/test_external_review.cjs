// Exercise the actual owner renderer without a network connection or live credentials.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const js = fs.readFileSync(path.join(__dirname, '../crates/signet/src/authority/owner/assets/app.js'), 'utf8');
const element = {focus() {this.focused=true;}, addEventListener() {}, setAttribute() {}, classList: {toggle() {}}};
const context = vm.createContext({
  document: {body: {dataset: {preview: 'true'}}, getElementById: () => element, querySelectorAll: () => []},
  setInterval() {}
});
vm.runInContext(js, context);
const digest = '1234abcd'.repeat(8);
const html = context.reviewCard({
  agent_label: 'My <agent>', client_key: 'f'.repeat(64), expires_at: 1800000000,
  proposal_id: 'test', review: {kind:'external', issuer:'local-agent', request_digest:digest,
    document:'\n  <a href="https://example.test">A & B</a>\n<script>alert(1)</script>\n'}
});
assert.ok(html.includes('External action'));
assert.ok(html.includes('My &lt;agent&gt;'));
assert.ok(html.includes('ffffffff…ffff'));
assert.ok(html.includes('local-agent'));
assert.ok(html.includes('1234abcd…abcd') && html.includes(digest));
assert.ok(html.includes('\n  &lt;a href=&quot;https://example.test&quot;&gt;A &amp; B&lt;/a&gt;\n&lt;script&gt;alert(1)&lt;/script&gt;\n'));
assert.doesNotMatch(html, /<a\b|<script\b|Only this rule/);

// The first enrollment points at the existing backup form. No additional
// enrollment prompt appears on sign-in or after a backup has been added.
vm.runInContext('data.passkeys = [data.passkeys[0]]; render(true)', context);
assert.match(element.innerHTML, /locked out permanently/);
assert.equal(element.focused, true);
assert.match(element.innerHTML, /class="primary" data-action="view" data-view="passkeys">Add a backup passkey/);
context.render();
assert.doesNotMatch(element.innerHTML, /backup-warning/);
vm.runInContext('data.passkeys.push({id:"second"}); render(true)', context);
assert.doesNotMatch(element.innerHTML, /backup-warning/);

// The list holds summaries. The complete text comes from one request at a time.
// These checks press the page's own buttons.
(async () => {
  const PAGE = 2;
  const queue = count => Array.from({length: count}, (_, i) => ({
    filed: count - i, proposal_id: `p${i}`, client_key: 'f'.repeat(64), agent_label: 'An agent',
    expires_at: 4000000000, review: {kind: 'external', title: 'Approve?', request_digest: digest}}));
  const textOf = id => `The whole <text> of ${id}.`;
  const shownText = id => `The whole &lt;text&gt; of ${id}.`;
  let waiting, revision, asked, hold, holds, failing, signedIn;

  const open = async count => {
    waiting = queue(count); revision = 1; asked = []; hold = null; holds = '/api/request'; failing = null; signedIn = true;
    const nodes = {};
    const node = name => nodes[name] ||= {
      dataset: {}, style: {}, handlers: {}, classList: {add() {}, remove() {}, toggle() {}},
      addEventListener(event, handler) {this.handlers[event] = handler;},
      setAttribute() {}, scrollIntoView() {}, focus() {nodes.focused = name;},
      closest() {return null;}, getBoundingClientRect: () => ({top: 0, bottom: 0})
    };
    const summaries = rows => rows.slice(0, PAGE);
    const answers = {
      '/api/session': () => ({authenticated: signedIn, enrolled: true, csrf: 'c'}),
      '/api/dashboard': () => ({waiting: waiting.length, requests: summaries(waiting), rules: [], passkeys: [],
        policy_revision: revision, next: waiting.length > PAGE ? waiting[0].filed + 1 : null}),
      '/api/requests': body => {
        const rows = waiting.filter(p => p.filed < body.before);
        return {waiting: waiting.length, requests: summaries(rows), policy_revision: revision,
          next: rows.length > PAGE ? rows[PAGE - 1].filed : null};
      },
      '/api/request': body => {
        const found = waiting.find(p => p.proposal_id === body.proposal_id);
        return found && {...found, review: {...found.review, document: textOf(found.proposal_id)}};
      },
      '/api/logout': () => {signedIn = false; return {signed_out: true};}
    };
    const page = vm.createContext({
      document: {
        body: {dataset: {preview: 'false'}}, getElementById: node,
        // The rows the last render put on the page.
        querySelectorAll: selector => selector !== '[data-action="select"]' ? []
          : [...node('app').innerHTML.matchAll(/data-action="select" data-id="([^"]*)"/g)]
            .map(([, id]) => Object.assign(node(`row ${id}`), {dataset: {id}}))
      },
      fetch: async (path, init) => {
        const body = init.body && JSON.parse(init.body);
        asked.push([path, body]);
        if (hold && path === holds) await hold;
        if (path === failing) return {ok: false, json: async () => ({error: 'The service is away.'})};
        const answer = answers[path]?.(body);
        return {ok: Boolean(answer), json: async () => answer || {error: 'This request no longer waits.'}};
      },
      window: {PublicKeyCredential: true, innerHeight: 800}, navigator: {credentials: {}},
      setInterval() {}, setTimeout() {}, clearTimeout() {}
    });
    vm.runInContext(js, page);
    const settle = async () => {for (let i = 0; i < 20; i++) await new Promise(setImmediate);};
    await settle();
    return {
      nodes, settle, html: () => node('app').innerHTML,
      press: async (action, id) => {
        const button = {dataset: {action, id}};
        node('app').handlers.click({target: {closest: () => button}});
        await settle();
      },
      signOut: async () => {node('sign-out').handlers.click(); await settle();},
      rows: () => [...node('app').innerHTML.matchAll(/data-action="select" data-id="([^"]*)"/g)].map(([, id]) => id),
      state: name => vm.runInContext(name, page)
    };
  };
  const calls = path => asked.filter(([p]) => p === path);

  // Opening the inbox loads one full text, and "Show more" loads none.
  let page = await open(5);
  assert.deepEqual(calls('/api/request').map(([, b]) => b.proposal_id), ['p0']);
  assert.ok(page.html().includes(shownText('p0')));
  assert.match(page.html(), /Waiting for your say · 5/);
  assert.deepEqual(page.rows(), ['p0', 'p1']);
  await page.press('more');
  assert.deepEqual(page.rows(), ['p0', 'p1', 'p2', 'p3']);
  assert.equal(page.nodes.focused, 'row p2');
  assert.equal(calls('/api/request').length, 1);

  // A listed request that ends between two pages must not make another one skipped.
  waiting = waiting.filter(p => p.proposal_id !== 'p1');
  await page.press('more');
  assert.deepEqual(page.rows(), ['p0', 'p1', 'p2', 'p3', 'p4']);
  assert.doesNotMatch(page.html(), /Show more/);
  assert.match(page.html(), /Waiting for your say · 4/);

  // Selecting a request shows its own text, and the approval button names it.
  await page.press('select', 'p3');
  assert.ok(page.html().includes(shownText('p3')) && !page.html().includes(shownText('p0')));
  assert.match(page.html(), /data-action="approve" data-id="p3"/);
  assert.equal(page.nodes.focused, 'review-title');

  // Refresh keeps the open request, though it is not on the first page.
  await page.press('refresh');
  assert.equal(page.state('selected'), 'p3');
  assert.ok(page.html().includes(shownText('p3')) && page.rows().includes('p3'));

  // One that no longer waits shows no text and offers no approval.
  waiting = waiting.filter(p => p.proposal_id !== 'p2');
  await page.press('select', 'p2');
  assert.match(page.html(), /This request isn’t open/);
  assert.doesNotMatch(page.html(), /data-action="approve"|The whole/);
  assert.equal(page.nodes.error.textContent, 'This request no longer waits.');
  assert.equal(page.nodes.focused, 'row p2');

  // Nothing can be approved while another request's text is still loading.
  page = await open(2);
  await page.press('approve', 'p0');
  assert.deepEqual(calls('/api/auth/begin').map(([, b]) => b.proposal_id), ['p0']);
  asked.length = 0;
  let release;
  hold = new Promise(resolve => {release = resolve;});
  await page.press('select', 'p1');
  assert.match(page.html(), /aria-busy="true"><h2 id="review-title" tabindex="-1">Opening the request/);
  assert.doesNotMatch(page.html(), /The whole|data-action="(approve|reject)"|isn’t open/);
  assert.equal(page.nodes.focused, 'review-title');
  await page.press('approve', 'p0');
  assert.equal(calls('/api/auth/begin').length, 0);
  release();
  await page.settle();
  assert.ok(page.html().includes(shownText('p1')) && !page.html().includes(shownText('p0')));

  // If the open request ends while the inbox reloads, the page says so.
  hold = new Promise(resolve => {release = resolve;});
  await page.press('refresh');
  assert.match(page.html(), /Opening the request/);
  assert.doesNotMatch(page.html(), /data-action="approve"/);
  waiting = [];
  release();
  await page.settle();
  assert.match(page.html(), /This request isn’t open/);
  assert.doesNotMatch(page.html(), /data-action="approve"/);

  // While the inbox itself reloads, as after a decision, the earlier request and
  // its buttons are already gone. They don't come back if the reload fails.
  page = await open(2);
  holds = '/api/dashboard';
  hold = new Promise(resolve => {release = resolve;});
  await page.press('refresh');
  assert.match(page.html(), /Opening the request/);
  assert.doesNotMatch(page.html(), /The whole|data-action="(approve|reject)"/);
  failing = '/api/dashboard';
  release();
  await page.settle();
  assert.match(page.html(), /This request isn’t open/);
  assert.doesNotMatch(page.html(), /The whole|data-action="(approve|reject)"/);
  assert.equal(page.nodes.error.textContent, 'The service is away.');
  hold = failing = null;
  await page.press('refresh');
  assert.ok(page.html().includes(shownText('p0')));

  // After a rule change, "Show more" starts over instead of mixing two lists.
  page = await open(5);
  revision = 2;
  await page.press('more');
  assert.equal(calls('/api/dashboard').length, 2);
  assert.deepEqual(page.rows(), ['p0', 'p1']);

  // Signing out forgets the open request.
  await page.signOut();
  assert.equal(page.state('detail'), null);
  assert.doesNotMatch(page.html(), /The whole/);
})().catch(error => {console.error(error); process.exitCode = 1;});
