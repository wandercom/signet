// Exercise the actual owner renderer without a network connection or live credentials.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const js = fs.readFileSync(path.join(__dirname, '../crates/signet/src/authority/owner/assets/app.js'), 'utf8');
const element = {focus() {this.focused=true;}, addEventListener() {}, setAttribute() {}, classList: {toggle() {}}};
const context = vm.createContext({
  document: {body: {dataset: {preview: 'true'}}, getElementById: () => element, querySelectorAll: () => []},
  window: {addEventListener() {}}, setInterval() {}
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
assert.doesNotMatch(html, /<a\b|<script\b|Only this/);

// A pass names who carries it, the one place it counts and each limit, all as plain text.
const passCard = review => context.reviewCard({agent_label: 'My agent', client_key: 'f'.repeat(64), proposal_id: 'test', review: {
  kind: 'pass', title: 'Let <b>it</b> carry a yes?', holder: 'e'.repeat(64), holder_name: 'Codex <i>on</i> build', checker: 'build-<box>',
  purpose: 'Ship <the> notes', action: 'tool.<use>', parameters: {command: {one_of: ['publish <notes>', 'any']}, 'na<me>': 'any', count: {up_to: 3}},
  uses: 2, starts_at: 1800000000, expires_at: 1800003600, effect: 'It <works> there.', ...review}});
const pass = passCard();
assert.ok(pass.includes('Pass to carry') && pass.includes('A yes that it carries.') && pass.includes('It &lt;works&gt; there.'));
assert.ok(pass.includes('“Codex &lt;i&gt;on&lt;/i&gt; build”, a key you haven’t registered') && pass.includes('e'.repeat(64)));
assert.ok(pass.includes('build-&lt;box&gt;') && pass.includes('tool.&lt;use&gt;') && pass.includes('Ship &lt;the&gt; notes'));
assert.ok(pass.includes('One of &quot;publish &lt;notes&gt;&quot;, &quot;any&quot;') && pass.includes('With na&lt;me&gt;</dt><dd class="external-text">Anything<'));
assert.ok(pass.includes('A whole number from 1 to 3') && pass.includes('2 times'));
assert.doesNotMatch(pass, /<(b|i|box|the|works|use|notes|me)>/);
assert.ok(passCard({parameters: {}}).includes('Nothing else'));
// Two passes that an agent carries can differ in their limits or their key alone.
const carried = limits => vm.runInContext(`data.passes=[${JSON.stringify({proposal_id: 'one', agent_label: 'My agent', ends: 1, review: {
  kind: 'pass', title: 'A pass', action: 'tool.use', checker: 'build', holder: 'e'.repeat(64), holder_name: 'Codex', uses: 2, limits}})}];passesOut()`, context);
assert.ok(carried('{"na<me>":"any"}').includes('Only with {&quot;na&lt;me&gt;&quot;:&quot;any&quot;}') && carried('{}').includes('Nothing else goes with it'));
assert.ok(carried('{}').includes('eeeeeeee…eeee') && carried('{}').includes('2 times') && carried('x'.repeat(201)).includes('x…'));
assert.ok(passCard({parameters: {command: {one_of: ['any']}}}).includes('Only &quot;any&quot;'));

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
process.exitCode = 1; // Until they all ran: a page that never settles must not pass.
(async () => {
  const PAGE = 2;
  const queue = count => Array.from({length: count}, (_, i) => ({
    filed: count - i, proposal_id: `p${i}`, client_key: 'f'.repeat(64), agent_label: 'An agent',
    expires_at: 4000000000, review: {kind: 'external', title: 'Approve?', issuer: 'local-agent', request_digest: digest}}));
  const textOf = id => `The whole <text> of ${id}.`;
  const shownText = id => `The whole &lt;text&gt; of ${id}.`;
  let waiting, revision, asked, hold, holds, failing, signedIn, stored, tabs, answered, native, agents, stopped, undo, remembered, uncollected, refusals, waits, rules, delay, list, time, typed;

  const open = async (count, before) => {
    waiting = queue(count); revision = 1; asked = []; hold = null; holds = '/api/request'; failing = null; signedIn = true;
    stored = new Map(); tabs = []; native = stopped = false; undo = []; remembered = {requests: [], more: false}; uncollected = {requests: [], more: false}; refusals = []; waits = {others: 86400, topics: []}; rules = []; delay = {seconds: 172800, next: null}; list = '1.0'; typed = {}; time = Math.floor(Date.now() / 1000);
    agents = [{client_key: 'f'.repeat(64), agent_label: 'An <agent>', blocked: false, muted_until: null}];
    before?.();
    return openTab();
  };
  // Another tab, or the same one after a reload: nothing carries over but what the browser stored.
  const openTab = async (preview = false) => {
    const events = {};
    tabs.push(events);
    const store = (key, value) => {
      if ((stored.get(key) ?? null) === value) return;
      if (value === null) stored.delete(key); else stored.set(key, value);
      for (const other of tabs) if (other !== events) other.storage({key, newValue: value});
    };
    const nodes = {};
    const node = name => nodes[name] ||= {
      dataset: {}, style: {}, handlers: {}, classList: {add() {}, remove() {}, toggle() {}},
      addEventListener(event, handler) {this.handlers[event] = handler;},
      setAttribute() {}, scrollIntoView() {}, focus() {nodes.focused = name;},
      closest() {return null;}, getBoundingClientRect: () => ({top: 0, bottom: 0})
    };
    const summaries = rows => rows.slice(0, PAGE);
    // As the service does, leave out what a muted agent asked.
    const listed = () => waiting.filter(p => !agents.some(a => a.client_key === p.client_key && a.muted_until));
    const topic = p => p.review.kind === 'external' ? `external:${p.issuer || 'agent'}` : p.review.kind;
    const groups = () => {
      const all = {};
      for (const p of listed()) {
        const key = p.client_key + topic(p);
        (all[key] ||= {client_key: p.client_key, agent_label: p.agent_label, topic: topic(p), waiting: 0}).waiting++;
      }
      return {groups: Object.values(all), more: false};
    };
    const answers = {
      '/api/find': body => {
        // Reads a few at a time, as the service does when it runs out of time.
        const rest = listed().filter(p => !body.after || p.filed < body.after[1]), read = rest.slice(0, PAGE);
        const fits = p => (!body.client_key || p.client_key === body.client_key) && (!body.topic || topic(p) === body.topic)
          && textOf(p.proposal_id).includes(body.text);
        return {list, policy_revision: revision, requests: read.filter(fits),
          after: rest.length > PAGE ? [read.at(-1).expires_at, read.at(-1).filed] : null};
      },
      '/api/session': () => ({authenticated: signedIn, enrolled: true, csrf: 'c'}),
      '/api/dashboard': () => native ? {native_rings: true, policy_revision: revision, catalog: {rings: {}, rules: {}, assets: {}}, assignments: [],
        agents: Object.fromEntries(agents.map(a => [a.client_key, a.agent_label])), requests: [], rules: [], passkeys: []}
        : ({waiting: listed().length, requests: summaries(listed()), rules, rule_delay: delay, list, time,
        passkeys: [{id: 'key1', label: 'My key'}, {id: 'key2', label: 'My other key'}],
        newest: waiting[0]?.filed ?? null, stopped, undo, remembered, uncollected, refusals, waits, groups: groups(),
        agents: agents.map(a => ({waiting: waiting.length, newest: waiting[0]?.filed ?? null, ...a})),
        policy_revision: revision, next: waiting.length > PAGE ? waiting[0].filed + 1 : null}),
      '/api/requests': body => {
        const rows = listed().filter(p => p.filed < body.before);
        return {list, waiting: listed().length, requests: summaries(rows), policy_revision: revision, newest: waiting[0]?.filed ?? null,
          next: rows.length > PAGE ? rows[PAGE - 1].filed : null};
      },
      '/api/request': body => {
        const found = listed().find(p => p.proposal_id === body.proposal_id);
        return found && {...found, review: {...found.review, document: textOf(found.proposal_id)}};
      },
      '/api/auth/finish': () => answered,
      '/api/control': () => answered,
      '/api/logout': () => {signedIn = false; return {signed_out: true};}
    };
    const page = vm.createContext({
      document: {
        body: {dataset: {preview: String(preview)}}, getElementById: node,
        // The rows the last render put on the page.
        querySelectorAll: selector => selector !== '[data-action="select"]' ? []
          : [...node('app').innerHTML.matchAll(/data-action="select" data-id="([^"]*)"/g)]
            .map(([, id]) => Object.assign(node(`row ${id}`), {dataset: {id}}))
      },
      fetch: async (path, init) => {
        const body = init.body && JSON.parse(init.body);
        asked.push([path, body]);
        if (hold && path === holds) await hold;
        if (path === failing || failing === 'everything') return {ok: false, status: 502, json: async () => ({error: 'The service is away.'})};
        if (path === '/unreadable') return {ok: false, status: 502, json: async () => {throw new SyntaxError();}};
        const answer = answers[path]?.(body);
        return {ok: Boolean(answer), status: answer ? 200 : 410, json: async () => answer || {error: 'This request no longer waits.'}};
      },
      window: {PublicKeyCredential: true, innerHeight: 800, addEventListener(event, handler) {events[event] = handler;}},
      navigator: {credentials: {get: async () => ({})}},
      localStorage: {getItem: key => stored.get(key) ?? null, setItem: (key, value) => store(key, String(value)), removeItem: key => store(key, null)},
      FormData: class {get(name) {return typed[name] ?? 'A name';}},
      setInterval() {}, setTimeout() {}, clearTimeout() {}
    });
    // Everything the page ever showed, however briefly.
    const written = [];
    let current = '';
    Object.defineProperty(node('app'), 'innerHTML', {get: () => current, set: html => {written.push(current = html);}});
    vm.runInContext(js, page);
    const settle = async () => {for (let i = 0; i < 20; i++) await new Promise(setImmediate);};
    await settle();
    return {
      nodes, settle, events, written, context: page, html: () => node('app').innerHTML,
      press: async (action, id, {gone = false, view} = {}) => {
        if (!gone) assert.ok(node('app').innerHTML.includes(`data-action="${action}"${id ? ` data-id="${id}"` : ''}`), `no ${action} button`);
        const seconds = action === 'mute' ? '3600' : undefined;
        const button = {dataset: {action, id, view, seconds}};
        node('app').handlers.click({target: {closest: () => button}});
        await settle();
      },
      pick: (id, checked = true) => node('app').handlers.change({target: {dataset: {pick: id}, checked}}),
      submit: async id => {
        assert.ok(node('app').innerHTML.includes(`<form id="${id}"`), `no ${id} form`);
        node('app').handlers.submit({preventDefault() {}, target: {id, reportValidity: () => true}});
        await settle();
      },
      signOut: async () => {node('sign-out').handlers.click(); await settle();},
      shown: id => new RegExp(`data-id="${id}" aria-pressed="true"`).test(node('app').innerHTML),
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

  // It is loaded once. If that fails, it stays selected: no other request opens
  // in its place, and the next refresh brings it back.
  asked.length = 0;
  failing = '/api/request';
  await page.press('refresh');
  assert.deepEqual(calls('/api/request').map(([, b]) => b.proposal_id), ['p3']);
  assert.equal(page.state('selected'), 'p3');
  assert.match(page.html(), /No request is open/);
  assert.doesNotMatch(page.html(), /The whole|data-action="(approve|reject)"/);
  assert.equal(page.nodes.error.textContent, 'The service is away.');
  failing = null;
  await page.press('refresh');
  assert.equal(page.nodes.error.hidden, true);
  assert.ok(page.html().includes(shownText('p3')) && page.rows().includes('p3'));
  assert.equal(page.nodes.notice.textContent, undefined);

  // Selecting one that no longer waits means that the list is old. It loads again,
  // opens another request in its place, and says so.
  waiting = waiting.filter(p => p.proposal_id !== 'p2');
  await page.press('select', 'p2');
  assert.equal(page.state('selected'), 'p0');
  assert.ok(page.html().includes(shownText('p0')) && !page.rows().includes('p2'));
  assert.equal(page.nodes.notice.textContent, 'The request you had open is no longer in your list.');
  assert.equal(page.nodes.error.hidden, true);
  assert.equal(page.nodes.focused, 'review-title');
  // If it doesn't load, the old list doesn't come back.
  waiting = waiting.filter(p => p.proposal_id !== 'p3');
  failing = '/api/dashboard';
  await page.press('select', 'p3');
  assert.match(page.html(), /Your Signet didn’t load/);
  assert.deepEqual(page.rows(), []);

  // Nothing can be approved while another request's text is still loading.
  page = await open(2);
  await page.press('approve', 'p0');
  assert.deepEqual(calls('/api/auth/begin').map(([, b]) => b.proposal_id), ['p0']);
  asked.length = 0;
  let release;
  hold = new Promise(resolve => {release = resolve;});
  await page.press('select', 'p1');
  assert.match(page.html(), /aria-busy="true"><h2 id="review-title" tabindex="-1">Opening the request/);
  assert.doesNotMatch(page.html(), /The whole|data-action="(approve|reject)"|No request is open|no longer waits/);
  assert.equal(page.nodes.focused, 'review-title');
  await page.press('approve', 'p0', {gone: true});
  assert.equal(calls('/api/auth/begin').length, 0);
  release();
  await page.settle();
  assert.ok(page.html().includes(shownText('p1')) && !page.html().includes(shownText('p0')));

  // If the last request ends while it reloads, the page says so.
  waiting = waiting.filter(p => p.proposal_id === 'p1');
  hold = new Promise(resolve => {release = resolve;});
  await page.press('refresh');
  assert.match(page.html(), /Opening the request/);
  assert.doesNotMatch(page.html(), /data-action="approve"/);
  waiting = [];
  release();
  await page.settle();
  assert.match(page.html(), /You’re all clear/);
  assert.equal(page.nodes.notice.textContent, 'The request you had open is no longer in your list.');

  // After a decision the next request opens from its start, without asking for the
  // decided one.
  const decides = (tab, state) => vm.runInContext(`authenticate = async intent => (end(intent), await finish('/api/auth/finish', intent))`,
    Object.assign(tab.context, {end: intent => {answered = {state}; if (intent.proposal_id) waiting = waiting.filter(p => p.proposal_id !== intent.proposal_id);}}));
  page = await open(3);
  decides(page, 'rejected');
  await page.press('select', 'p1');
  asked.length = 0;
  await page.press('reject', 'p1');
  assert.deepEqual(calls('/api/request').map(([, b]) => b.proposal_id), ['p0']);
  assert.ok(page.html().includes(shownText('p0')) && !page.rows().includes('p1'));
  assert.equal(page.nodes.notice.textContent, '1 request declined. Asking again gets the same no for an hour.');
  assert.equal(page.nodes.focused, 'review-title');

  // Whatever is sent, nothing from before it stays while the answer is on its way or if
  // the reload fails: no request, count, rule, passkey or claim that nothing waits.
  for (const [change, state] of [['approve', 'approved'], ['approve', 'committed'], ['reject', 'rejected'],
    ['revoke', 'revoked'], ['add', 'enrolled'], ['ring', 'committed']]) {
    page = await open(5);
    decides(page, state);
    if (change === 'revoke' || change === 'add') await page.press('view', undefined, {view: 'passkeys'});
    if (change === 'revoke') await page.press('revoke-review', 'key1');
    if (change === 'ring') vm.runInContext(`data.native_rings = true; data.catalog = null; view = 'rings'; nativeChallenge =
      {expires_at: 4000000000, options: {}, review: {title: 'An old change', effect: '', action: {}}};
      options = value => value; credentialJSON = () => ({}); render();`, page.context);
    answered = {state};
    failing = '/api/dashboard';
    holds = '/api/auth/finish';
    hold = new Promise(resolve => {release = resolve;});
    if (change === 'add') await page.submit('add-passkey');
    else await page.press(change === 'ring' ? 'native-confirm' : change, change === 'revoke' ? 'key1' : change === 'ring' ? undefined : 'p0');
    const old = /class="(request|count|key-row)"|The whole|all clear|Show more|My key|An old change|data-action="(approve|reject|revoke|native-confirm)"/;
    assert.match(page.html(), /Checking what is waiting/, `${change} ${state}`);
    assert.doesNotMatch(page.html(), old);
    release();
    await page.settle();
    assert.match(page.html(), /Your Signet didn’t load/, `${change} ${state}`);
    assert.doesNotMatch(page.html(), old);
    assert.equal(page.nodes.error.textContent, 'The service is away.');
    assert.equal(page.nodes['sign-out'].hidden, false);
    failing = null;
    native = change === 'ring';
    if (native) waiting = [];
    await page.press('refresh');
    if (change === 'ring') {
      assert.match(page.html(), /Rings, rules and assets/);
      // Native rings have no request queue, so there is nothing to stop, mute or block.
      assert.doesNotMatch(page.html(), /data-view="agents"/);
      await page.press('view', undefined, {view: 'inbox'});
      assert.match(page.html(), /all clear/);
    }
    assert.doesNotMatch(page.html(), /didn’t load|An old change|danger-confirm/);
  }

  // While the inbox reloads, everything from before is already gone, and it doesn't
  // come back if the reload fails.
  page = await open(2);
  holds = '/api/dashboard';
  hold = new Promise(resolve => {release = resolve;});
  await page.press('refresh');
  assert.match(page.html(), /Checking what is waiting/);
  assert.doesNotMatch(page.html(), /The whole|class="(request|count)"|data-action="(approve|reject)"/);
  failing = '/api/dashboard';
  release();
  await page.settle();
  assert.match(page.html(), /Your Signet didn’t load/);
  assert.doesNotMatch(page.html(), /The whole|class="(request|count)"|data-action="(approve|reject)"/);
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

  // Signing out takes everything off the page at once, even if the service is away.
  for (const away of ['/api/logout', '/api/session', 'everything', null]) {
    page = await open(2);
    failing = away;
    holds = '/api/logout';
    hold = new Promise(resolve => {release = resolve;});
    await page.signOut();
    assert.equal(page.state('detail'), null);
    assert.match(page.html(), /Signing out…/);
    assert.equal(page.nodes['sign-out'].hidden, true);
    assert.doesNotMatch(page.html(), /The whole|class="request"/);
    release();
    await page.settle();
    assert.doesNotMatch(page.html(), /The whole|class="request"/);
    if (away === '/api/session') assert.match(page.html(), /Your Signet didn’t load/);
    assert.equal(page.nodes.error.textContent, !away ? undefined : away === '/api/session' ? 'The service is away.'
      : 'The service didn’t confirm that you’re signed out.');
    if (away !== '/api/logout' && away !== 'everything') continue;
    // Not confirmed: the inbox stays hidden until the owner chooses. Signing out
    // again works, and so does going back.
    assert.match(page.html(), /You may still be signed in/);
    assert.match(page.html(), /id="sign-out-again" data-action="sign-out"/);
    assert.equal(page.nodes.focused, 'sign-out-again');
    failing = null;
    if (away === 'everything') {
      // If they don't load either, signing out is still there.
      failing = '/api/dashboard';
      await page.press('show');
      assert.match(page.html(), /Your Signet didn’t load/);
      assert.equal(page.nodes['sign-out'].hidden, false);
      failing = null;
      await page.press('refresh');
      assert.ok(page.html().includes(shownText('p0')));
    } else {
      await page.press('sign-out');
      assert.match(page.html(), /Welcome back/);
      assert.equal(page.nodes.error.hidden, true);
      assert.equal(signedIn, false);
    }
  }
  // If the sign-in had already ended, a refused sign-out needs no second one.
  page = await open(2);
  const second = await openTab();
  signedIn = false;
  failing = '/api/logout';
  await page.signOut();
  assert.match(page.html(), /Welcome back/);
  await second.settle();
  assert.match(second.html(), /Welcome back/);
  assert.equal(stored.get('signet-hidden'), undefined);
  assert.equal(page.nodes.error.textContent, undefined);

  // An unconfirmed sign-out keeps the requests hidden in every tab, after a reload and
  // when Back brings an old copy of the page back, until the owner chooses.
  const isHidden = tab => {
    assert.match(tab.html(), /You may still be signed in/);
    assert.doesNotMatch(tab.html(), /class="(row|standing|tile)/);
    assert.doesNotMatch(tab.html(), /The whole|class="(request|count)"/);
    assert.equal(tab.nodes['sign-out'].hidden, true);
  };
  for (const choice of ['show', 'sign-out']) {
    page = await open(2);
    const other = await openTab();
    assert.ok(other.html().includes(shownText('p0')));
    failing = '/api/logout';
    await page.signOut();
    isHidden(page);
    await other.settle();
    isHidden(other);
    asked.length = 0;
    const reloaded = await openTab();
    isHidden(reloaded);
    page.events.pageshow({persisted: true});
    await page.settle();
    isHidden(page);
    assert.equal(calls('/api/dashboard').length, 0);
    failing = null;
    await reloaded.press(choice);
    for (const tab of [page, other, reloaded]) {
      await tab.settle();
      if (choice === 'show') assert.ok(tab.html().includes(shownText('p0')));
      else assert.match(tab.html(), /Welcome back/);
    }
    // The next sign-in or reload starts normally.
    signedIn = true;
    assert.ok((await openTab()).html().includes(shownText('p0')));
  }
  page = await open(2);
  failing = '/api/logout';
  await page.signOut();
  assert.match(page.html(), /hidden in this browser\./);
  // It also holds where the browser stores nothing, for as long as the page is open.
  for (const blocked of ['setItem', 'getItem = localStorage.setItem = localStorage.removeItem']) {
    page = await open(2);
    vm.runInContext(`localStorage.${blocked} = () => {throw new Error('blocked');}`, page.context);
    failing = '/api/logout';
    await page.signOut();
    isHidden(page);
    // It doesn't promise more than this page can do.
    assert.match(page.html(), /hidden on this page until you close or reload it/);
    page.events.pageshow({persisted: true});
    await page.settle();
    isHidden(page);
    await page.press('show');
    assert.ok(page.html().includes(shownText('p0')));
  }

  // A confirmed sign-out or a decision in one tab reaches the others, even one that is
  // still loading: what it was loading never shows.
  page = await open(3);
  let other = await openTab();
  decides(page, 'committed');
  await page.press('approve', 'p0');
  await other.settle();
  assert.deepEqual(other.rows(), ['p1', 'p2']);
  assert.equal(other.nodes.notice.textContent, 'The request you had open is no longer in your list.');
  hold = new Promise(resolve => {release = resolve;});
  await other.press('select', 'p2');
  holds = null;
  await page.signOut();
  assert.match(other.html(), /Checking what is waiting/);
  other.written.length = 0;
  release();
  await other.settle();
  assert.match(other.html(), /Welcome back/);
  assert.doesNotMatch(other.written.join(), /The whole|class="request"/);
  // Showing the requests in one tab while another's sign-out is on its way doesn't keep them
  // there once it is confirmed.
  page = await open(2);
  other = await openTab();
  holds = '/api/logout';
  hold = new Promise(resolve => {release = resolve;});
  await page.signOut();
  await other.settle();
  isHidden(other);
  await other.press('show');
  assert.ok(other.html().includes(shownText('p0')));
  release();
  await page.settle();
  await other.settle();
  for (const tab of [page, other]) assert.match(tab.html(), /Welcome back/);
  // A late answer that no one is signed in doesn't undo hiding that came after it was asked.
  page = await open(2);
  signedIn = false;
  holds = '/api/session';
  hold = new Promise(resolve => {release = resolve;});
  await page.press('refresh');
  stored.set('signet-hidden', 'later');
  release();
  await page.settle();
  assert.equal(stored.get('signet-hidden'), 'later');
  // An old copy doesn't stay hidden after the owner chose to show the requests elsewhere.
  page = await open(2);
  failing = '/api/logout';
  await page.signOut();
  isHidden(page);
  stored.clear();
  page.events.pageshow({persisted: true});
  await page.settle();
  assert.ok(page.html().includes(shownText('p0')));
  // Signing in again opens the request that was open, or says that it ended.
  failing = null;
  for (const ends of [false, true]) {
    page = await open(3);
    await page.press('select', 'p1');
    signedIn = false;
    await page.press('refresh');
    assert.match(page.html(), /Welcome back/);
    if (ends) waiting = waiting.filter(p => p.proposal_id !== 'p1');
    vm.runInContext(`authenticate = async () => (signIn(), {state: 'signed_in'})`, Object.assign(page.context, {signIn: () => {signedIn = true;}}));
    await page.press('login');
    assert.equal(page.state('selected'), ends ? 'p0' : 'p1');
    assert.equal(page.nodes.notice.textContent, ends ? 'The request you had open is no longer in your list.' : 'Passkey verified.');
  }
  // One passkey check declines the requests that were picked, and nothing else.
  const key = 'f'.repeat(64);
  const sent = (tab, state, more = {}) => vm.runInContext(
    `authenticate = async intent => {answer(intent); return finish('/api/auth/finish', intent);}`,
    Object.assign(tab.context, {answer: () => {answered = {state, ...more};}}));
  page = await open(3);
  await page.press('more');
  assert.ok(page.html().includes('id="reject-picked" data-action="reject-picked" hidden'));
  for (const id of ['p0', 'p2']) page.pick(id);
  page.pick('p1');
  page.pick('p1', false);
  assert.equal(page.nodes['reject-picked'].textContent, 'Decline 2 picked');
  assert.equal(page.nodes['reject-picked'].hidden, false);
  // Opening another request, or leaving the list, keeps what was picked.
  await page.press('select', 'p1');
  assert.match(page.html(), /Decline 2 picked/);
  assert.match(page.html(), /data-pick="p0"[^>]* checked/);
  assert.doesNotMatch(page.html(), /data-pick="p1"[^>]* checked/);
  sent(page, 'rejected', {declined: 2});
  asked.length = 0;
  const ended = waiting.filter(p => p.proposal_id !== 'p1');
  undo = [{batch: 'b1', declined: 2, undo_until: 4000000000}];
  waiting = waiting.filter(p => !ended.includes(p));
  await page.press('reject-picked');
  assert.deepEqual({...calls('/api/auth/finish')[0][1]}, {purpose: 'reject_selected', proposal_ids: ['p0', 'p2']});
  assert.equal(page.nodes.notice.textContent, '2 requests declined. Asking again gets the same no for an hour.');
  assert.deepEqual(page.rows(), ['p1']);
  assert.equal(page.state('picked.size'), 0);
  // The decline can be undone from every view, in any tab, without a passkey.
  for (const view of ['passkeys', 'agents', 'inbox']) {
    await page.press('view', undefined, {view});
    assert.match(page.html(), /Declined 2 requests\.<\/span>.*data-action="undo" data-id="b1"/);
  }
  answered = {state: 'undone', restored: 2};
  undo = [];
  waiting = queue(3);
  asked.length = 0;
  await page.press('undo', 'b1');
  assert.deepEqual({...calls('/api/control')[0][1]}, {control: 'undo_decline', batch: 'b1'});
  assert.equal(calls('/api/auth/begin').length, 0);
  assert.equal(page.nodes.notice.textContent, '2 requests back in your list. Nothing was approved.');
  assert.deepEqual(page.rows(), ['p0', 'p1']);
  assert.doesNotMatch(page.html(), /data-action="undo"/);
  // An offer to undo goes away when its time is over.
  const late = {dataset: {undoUntil: '1'}, hidden: false}, open_ = {dataset: {undoUntil: '4000000000'}, hidden: false};
  page.context.document.querySelectorAll = selector => selector === '[data-undo-until]' ? [late, open_] : [];
  vm.runInContext('tick()', page.context);
  assert.deepEqual([late.hidden, open_.hidden], [true, false]);
  // A request that no longer waits doesn't stay picked.
  page = await open(3);
  page.pick('p0');
  page.pick('p1');
  waiting = waiting.filter(p => p.proposal_id !== 'p0');
  await page.press('refresh');
  assert.deepEqual([...page.state('picked')], ['p1']);

  // "Decline all" names the newest request that the page counted, and the agent if it is one's.
  for (const [button, id, client_key] of [['reject-all', undefined, null], ['reject-agent', key, key]]) {
    page = await open(5);
    const newer = {...waiting[0], filed: 6, proposal_id: 'newer'};
    waiting.unshift(newer);
    await page.press('more'); // The count is now 6, so all 6 go.
    assert.match(page.html(), /Waiting for your say · 6/);
    waiting.unshift({...newer, filed: 7, proposal_id: 'unseen'});
    if (id) await page.press('view', undefined, {view: 'agents'});
    sent(page, 'rejected', {declined: 6});
    asked.length = 0;
    await page.press(button, id);
    assert.deepEqual({...calls('/api/auth/finish')[0][1]}, {purpose: 'reject_waiting', client_key, through: id ? 5 : 6, list});
  }

  // D1–D2: Show more counts the sixth request overall, but only a dashboard
  // refresh lets the group decline it. Start each click from its own inbox so
  // a failed passkey challenge cannot refresh the other case.
  for (const refresh of [false, true]) {
    page = await open(5, () => {
      list = '2.0';
      for (const request of waiting) request.issuer = request.review.issuer;
    });
    assert.match(page.html(), /Waiting for your say · 5/);
    waiting.unshift({...waiting[0], filed: 6, proposal_id: 'newer'});
    await page.press('more');
    assert.match(page.html(), /Waiting for your say · 6/);
    assert.ok(page.rows().includes('p2'), 'Show more must append the next page');
    if (refresh) await page.press('refresh');

    const group = page.html().match(/data-action="reject-group" data-id="([^"]+)"[^>]*>\s*Decline (\d+)</);
    assert.ok(group, 'missing group decline button');
    assert.equal(group[2], refresh ? '6' : '5');
    await page.press('reject-group', group[1]);
    const attempts = calls('/api/auth/begin').map(([, {purpose, client_key, topic, through, list}]) =>
      ({purpose, client_key, topic, through, list}));
    assert.deepEqual(attempts, [{
      purpose: 'reject_waiting', client_key: key, topic: 'external:local-agent', through: refresh ? 6 : 5, list: '2.0'
    }]);
  }

  // The first page can repeat the dashboard rows while counting a new arrival.
  // If the next page fails, "Decline all" still offers the old count.
  let arrival;
  page = await open(6, () => {
    for (const request of waiting) {
      request.filed += 10; // The cutoff is an ID, not the number waiting.
      request.review.request_digest = request.filed.toString(16).padStart(64, '0');
    }
    arrival = waiting.shift();
  });
  waiting.unshift(arrival);
  const fetchPage = page.context.fetch;
  page.context.fetch = (path, init) => {
    if (path === '/api/requests' && calls(path).length === 1) failing = path;
    return fetchPage(path, init);
  };
  await page.press('more');
  assert.deepEqual(calls('/api/requests').map(([, body]) => body.before), [16, 14]);
  assert.equal(page.nodes.error.textContent, 'The service is away.');
  assert.match(page.html(), /data-action="reject-all">Decline all 5</);
  await page.press('reject-all');
  assert.deepEqual(calls('/api/auth/begin').map(([, body]) => body), [
    {purpose: 'reject_waiting', client_key: null, through: 15, list: '1.0'}
  ]);

  // A request that came back to the list, by an undo or because a mute ended, loads the
  // whole list again, so that "Decline all" never counts one that the page didn't show.
  page = await open(5);
  waiting.splice(1, 0, {...waiting[0], filed: 4.5, proposal_id: 'back'});
  list = '2.0';
  asked.length = 0;
  await page.press('more');
  assert.equal(calls('/api/dashboard').length, 1);
  assert.deepEqual(page.rows(), ['p0', 'back']);
  assert.match(page.html(), /Waiting for your say · 6/);

  // Muting the agent whose request is open closes that request, and opens the next one's.
  for (const others of [0, 1]) {
    page = await open(3, () => {
      agents.push({client_key: 'e'.repeat(64), agent_label: 'Another', blocked: false, muted_until: null});
      if (others) waiting[1].client_key = agents[1].client_key;
    });
    assert.ok(page.html().includes(shownText('p0')));
    await page.press('view', undefined, {view: 'agents'});
    answered = {state: 'muted'};
    agents[0].muted_until = 4000000000;
    await page.press('mute', key);
    await page.press('view', undefined, {view: 'inbox'});
    assert.ok(!page.html().includes(shownText('p0')));
    assert.equal(page.html().includes(shownText('p1')), Boolean(others));
    assert.deepEqual(page.rows(), others ? ['p1'] : []);
  }

  // The service's clock decides when an undo and a request end, not this device's.
  for (const off of [-3600, 3600]) {
    page = await open(1, () => {time += off; waiting[0].expires_at = time + 90;});
    const [ending, over] = [30, -5].map(left => ({dataset: {undoUntil: String(time + left)}, hidden: false}));
    page.context.document.querySelectorAll = selector => selector === '[data-undo-until]' ? [ending, over] : [];
    vm.runInContext('tick()', page.context);
    assert.deepEqual([ending.hidden, over.hidden], [false, true]);
    assert.match(page.nodes.expiry.textContent, /^Expires in 1:[23]\d$/);
  }

  // A yes that the agent didn't come for yet shows under the list, and the owner can take it
  // back without a passkey.
  page = await open(1);
  assert.doesNotMatch(page.html(), /not collected yet|take-back/);
  sent(page, 'approved', {kind: 'external', collect_by: 3000000000});
  uncollected.requests = [{...waiting[0], until: 3000000000},
    {proposal_id: 'buy', client_key: 'e'.repeat(64), agent_label: 'A <shop>', until: 3000000060, review: {kind: 'purchase', title: 'A <lamp>',
      purchase: {merchant: 'lamps <co>', currency: 'USD', total_minor: '7500'}}}];
  waiting = [];
  await page.press('approve', 'p0');
  assert.equal(page.nodes.notice.textContent,
    `Approved once. It’s there for the agent until ${new Date(3e12).toLocaleString()}, and you can take it back until the agent collects it.`);
  // Also while nothing else waits, and with what the agents wrote shown as text.
  assert.match(page.html(), /You’re all clear[^]*Approved, not collected yet[^]*data-action="take-back" data-id="p0"[^]*A &lt;lamp&gt;[^]*lamps &lt;co&gt;, USD 75\.00 · A &lt;shop&gt;[^]*data-action="take-back" data-id="buy"/);
  assert.doesNotMatch(page.html(), /<shop>|<lamp>|Only those that end soonest/);
  assert.ok(page.html().includes(`There for it until ${new Date(3000000060e3).toLocaleString()}`));
  assert.match(page.html(), /aria-label="Take back your yes to A &lt;shop&gt;: A &lt;lamp&gt;"/);
  // Blocking the agent takes it away as well, and the page says so before.
  const askToBlock = async () => {
    await page.press('view', undefined, {view: 'agents'});
    await page.press('block-review', 'f'.repeat(64));
    const html = page.html();
    await page.press('cancel-block');
    await page.press('view', undefined, {view: 'inbox'});
    return html;
  };
  assert.match(await askToBlock(), /What you approved and it didn’t collect is taken away\./);
  waiting = queue(1);
  answered = {state: 'taken_back'};
  uncollected = {requests: uncollected.requests.slice(1), more: true};
  asked.length = 0;
  await page.press('take-back', 'p0');
  assert.deepEqual({...calls('/api/control')[0][1]}, {control: 'take_back', proposal_id: 'p0'});
  assert.equal(calls('/api/auth/begin').length, 0);
  assert.equal(page.nodes.notice.textContent, 'Taken back. The request waits for you again, and nothing is approved.');
  assert.deepEqual(page.rows(), ['p0']);
  assert.match(page.html(), /class="workspace"[^]*Approved, not collected yet[^]*Only those that end soonest are shown/);
  assert.doesNotMatch(await askToBlock(), /What you approved/);
  // The preview does the same.
  page = await openTab(true);
  await page.settle();
  const kept = () => page.state('data.uncollected.requests.map(r => r.proposal_id)').join();
  await page.press('approve', 'lamp');
  assert.equal(kept(), 'lamp');
  assert.match(page.html(), /Approved, not collected yet[^]*data-action="take-back" data-id="lamp"/);
  await page.press('take-back', 'lamp');
  assert.equal(kept(), '');
  assert.equal(page.state('data.requests[0].proposal_id'), 'lamp');
  await page.press('select', 'lamp');
  await page.press('approve', 'lamp');
  // A rule change ends a purchase that wasn't collected, and so do a block and a removed passkey.
  assert.equal(kept(), 'lamp');
  await page.press('approve', 'electronics');
  assert.equal(kept(), '');
  for (const end of ['block', 'passkey']) {
    page = await openTab(true);
    await page.settle();
    await page.press('approve', 'lamp');
    if (end === 'block') {
      await page.press('view', undefined, {view: 'agents'});
      await page.press('block-review', 'fictional-preview-agent');
      await page.press('block', 'fictional-preview-agent');
    } else {
      await page.press('view', undefined, {view: 'passkeys'});
      await page.press('revoke-review', 'backup');
      await page.press('revoke', 'backup');
    }
    assert.equal(kept(), '', end);
  }
  // What the owner declined a moment ago stays declined when an agent repeats it, until
  // the owner lets it be asked again with a passkey.
  page = await open(2);
  const declinedView = () => page.press('view', undefined, {view: 'agents'});
  await declinedView();
  assert.doesNotMatch(page.html(), /Declined earlier|data-action="forget/);
  const old = {...queue(1)[0], proposal_id: 'old', until: time + 1800};
  const spent = {proposal_id: 'spent', agent_label: 'A <shop>', until: time + 60, review: {kind: 'purchase', title: 'A <lamp>',
    purchase: {merchant: 'lamps <co>', currency: 'USD', total_minor: '7500'}}};
  remembered = {requests: [old, spent], more: false};
  await page.press('refresh');
  assert.match(page.html(), /Declined earlier/);
  assert.match(page.html(), /data-action="forget" data-id="old"[^]*A &lt;lamp&gt;[^]*lamps &lt;co&gt;, USD 75\.00 · A &lt;shop&gt;[^]*data-action="forget" data-id="spent"/);
  assert.match(page.html(), /Approve\?<\/strong><p>local-agent, [0-9a-f]{4}[^<]* · An agent</);
  assert.doesNotMatch(page.html(), /<shop>|<lamp>|Older ones aren’t shown/);
  assert.ok(page.html().includes(new Date(old.until * 1000).toLocaleTimeString()));
  remembered.more = true;
  await page.press('refresh');
  assert.match(page.html(), /Older ones aren’t shown/);
  for (const [action, id, count, news] of [
    ['forget', 'old', 1, '1 request can be asked again. Nothing was approved.'],
    ['forget-all', undefined, 3, '3 requests can be asked again. Nothing was approved.']]) {
    sent(page, 'forgotten', {forgotten: count});
    asked.length = 0;
    await page.press(action, id);
    assert.deepEqual({...calls('/api/auth/finish')[0][1]}, {purpose: 'forget_declined', proposal_id: id ?? null});
    assert.equal(calls('/api/control').length, 0);
    assert.equal(page.nodes.notice.textContent, news);
  }
  // The preview keeps them too, except what a block ended.
  page = await openTab(true);
  await page.settle();
  await page.press('reject', 'lamp');
  await page.press('reject-all');
  await declinedView();
  assert.deepEqual(page.state('data.remembered.requests.map(r => r.proposal_id)').join(), 'electronics,limit,lamp');
  await page.press('forget', 'limit');
  assert.equal(page.state('data.remembered.requests.map(r => r.proposal_id)').join(), 'electronics,lamp');
  await page.press('forget-all');
  assert.doesNotMatch(page.html(), /Declined earlier/);
  page = await openTab(true);
  await page.settle();
  await declinedView();
  for (const step of ['block-review', 'block']) await page.press(step, page.state('data.agents[0].client_key'));
  assert.match(page.html(), /Blocked\. Everything/);
  assert.doesNotMatch(page.html(), /Declined earlier/);

  // The preview hides what a muted agent asked, as the service does.
  page = await openTab(true);
  await page.settle();
  const demo = page.state('data.agents[0].client_key');
  const agentsView = () => page.press('view', undefined, {view: 'agents'});
  assert.equal(page.rows().length, 3);
  await agentsView();
  await page.press('mute', demo);
  assert.match(page.html(), /Decline all 3/);
  await page.press('view', undefined, {view: 'inbox'});
  assert.deepEqual(page.rows(), []);
  assert.match(page.html(), /3 more from muted agents/);
  assert.doesNotMatch(page.html(), /id="review-title"/);
  await agentsView();
  await page.press('unmute', demo);
  assert.equal(page.state('data.requests.length'), 3);
  await page.press('mute', demo);
  await page.press('reject-agent', demo);
  assert.doesNotMatch(page.html(), /Decline all/);
  await page.press('unmute', demo);
  assert.equal(page.state('data.requests.length'), 0);

  // Stopping, muting and blocking are one press, and only blocking asks once more.
  // Giving anything back goes through the passkey.
  page = await open(2);
  await page.press('view', undefined, {view: 'agents'});
  assert.match(page.html(), /An &lt;agent&gt;/);
  assert.doesNotMatch(page.html(), /<agent>|are stopped|Too much is waiting/);
  agents[0].full = true;
  await page.press('refresh');
  assert.match(page.html(), /Too much is waiting\.<\/strong> Its newest requests are refused until you answer some or they expire\. A decline makes room once you can’t undo it anymore\./);
  const controls = [
    ['stop', undefined, {control: 'stop_requests'}, 'stopped', () => {stopped = true;}, 'New requests are stopped.'],
    ['mute', key, {control: 'mute_agent', client_key: key, seconds: 3600}, 'muted',
      () => {agents[0].muted_until = 4000000000;}, 'Muted. Its requests don’t show in your list.'],
    ['block', key, {control: 'block_agent', client_key: key}, 'blocked', () => {agents[0].blocked = true;}, 'Blocked. 2 requests declined.']];
  for (const [action, id, body, state, change, news] of controls) {
    if (action === 'block') {
      await page.press('block-review', id);
      assert.match(page.html(), /The 2 it has waiting are declined for good/);
      await page.press('cancel-block');
      assert.doesNotMatch(page.html(), /data-action="block"/);
      await page.press('block-review', id);
    }
    answered = {state, declined: action === 'block' ? 2 : undefined};
    asked.length = 0;
    change();
    await page.press(action, id);
    assert.deepEqual({...calls('/api/control')[0][1]}, body);
    assert.equal(calls('/api/auth/begin').length, 0);
    assert.equal(page.nodes.notice.textContent, news);
    assert.doesNotMatch(page.html(), /Block now/);
    // It stays on the same view.
    assert.match(page.html(), /data-view="agents" aria-pressed="true"/);
  }
  assert.match(page.html(), /Blocked\. Everything it sends is refused/);
  // A blocked agent has nothing to answer, so its full queue is no news.
  assert.doesNotMatch(page.html(), /Too much is waiting/);
  agents[0].full = false;
  await page.press('view', undefined, {view: 'rules'});
  assert.match(page.html(), /New requests are stopped\.<\/strong> No agent can ask you/);
  agents[0].blocked = false;
  await page.press('refresh');
  await page.press('view', undefined, {view: 'inbox'});
  assert.match(page.html(), /2 more from muted agents/);
  for (const [action, id, body, state, news] of [
    ['resume', undefined, {purpose: 'resume_requests'}, 'resumed', 'Your agents can ask you again.'],
    ['unmute', key, {purpose: 'unmute_agent', client_key: key}, 'unmuted', 'Its requests show in your list again.'],
    ['unblock', key, {purpose: 'unblock_agent', client_key: key}, 'unblocked', 'Unblocked. It can ask you again.']]) {
    agents[0].blocked = action === 'unblock';
    await page.press('refresh');
    if (id) await page.press('view', undefined, {view: 'agents'});
    sent(page, state);
    asked.length = 0;
    await page.press(action, id);
    assert.deepEqual({...calls('/api/auth/finish')[0][1]}, body);
    assert.equal(calls('/api/control').length, 0);
    assert.equal(page.nodes.notice.textContent, news);
  }
  // A control that fails says so, and the page shows what the service has.
  page = await open(2);
  await page.press('view', undefined, {view: 'agents'});
  failing = '/api/control';
  await page.press('stop');
  assert.equal(page.nodes.error.textContent, 'The service is away.');
  assert.doesNotMatch(page.html(), /are stopped/);
  assert.match(page.html(), /data-action="stop"/);
  // Another tab hears of it.
  failing = null;
  other = await openTab();
  answered = {state: 'stopped'};
  stopped = true;
  await page.press('stop');
  await other.settle();
  assert.match(other.html(), /New requests are stopped/);

  // An old copy that the browser brings back loads again before it shows anything.
  page = await open(2);
  waiting = waiting.filter(p => p.proposal_id !== 'p0');
  page.events.pageshow({persisted: false});
  assert.ok(page.html().includes(shownText('p0')));
  page.events.pageshow({persisted: true});
  assert.doesNotMatch(page.html(), /The whole|class="request"/);
  await page.settle();
  assert.ok(page.html().includes(shownText('p1')) && !page.html().includes(shownText('p0')));

  // A refused decision may mean that the request was decided elsewhere.
  page = await open(2);
  vm.runInContext(`authenticate = async () => {end(); throw new Error('already handled');}`,
    Object.assign(page.context, {end: () => {waiting = waiting.filter(p => p.proposal_id !== 'p0');}}));
  await page.press('approve', 'p0');
  assert.equal(page.nodes.error.textContent, 'already handled');
  assert.equal(page.nodes.notice.textContent, 'The request you had open is no longer in your list.');
  assert.ok(page.html().includes(shownText('p1')) && !page.html().includes(shownText('p0')));
  // If the reload fails too, the old list doesn't stay.
  failing = '/api/dashboard';
  await page.press('approve', 'p1');
  assert.match(page.html(), /Your Signet didn’t load/);
  assert.deepEqual(page.rows(), []);
  assert.equal(page.nodes.error.textContent, 'already handled');
  // An answer that can't be read never claims that nothing was approved.
  page = await open(2);
  vm.runInContext(`authenticate = async intent => (end(intent.proposal_id), await api('/unreadable'))`,
    Object.assign(page.context, {end: id => {waiting = waiting.filter(p => p.proposal_id !== id);}}));
  await page.press('approve', 'p0');
  assert.match(page.nodes.error.textContent, /didn’t arrive. Check what is waiting/);
  assert.ok(page.html().includes(shownText('p1')) && !page.html().includes(shownText('p0')));
  // A cancelled passkey check leaves the request open, without loading it again.
  vm.runInContext(`authenticate = async () => {throw Object.assign(new Error(), {name: 'NotAllowedError'});}`, page.context);
  asked.length = 0;
  await page.press('approve', 'p1');
  assert.equal(asked.length, 0);
  assert.match(page.html(), /data-action="approve" data-id="p1"/);

  // One cancelled after a first step was sent loads the page again.
  page = await open(2);
  vm.runInContext(`authenticate = async () => {await finish('/api/auth/finish', {}); throw Object.assign(new Error(), {name: 'NotAllowedError'});}`, page.context);
  answered = {ceremony: 'registration'};
  await page.press('view', undefined, {view: 'passkeys'});
  await page.submit('add-passkey');
  assert.match(page.html(), /My key/);
  assert.match(page.nodes.error.textContent, /cancelled or unavailable/);

  // Nothing can be selected while the page first loads, and a failed first load
  // offers another try.
  let loading;
  page = await open(2, () => {holds = '/api/request'; hold = new Promise(resolve => {loading = resolve;});});
  await page.press('select', 'p1');
  assert.ok(page.shown('p0'));
  loading();
  await page.settle();
  assert.ok(page.shown('p0') && page.html().includes(shownText('p0')));
  page = await open(2, () => {failing = '/api/dashboard';});
  assert.match(page.html(), /Your Signet didn’t load.*data-action="refresh"/);
  failing = null;
  await page.press('refresh');
  assert.ok(page.html().includes(shownText('p0')));

  // Finding a request among many. The page goes on until it has something to show.
  const finds = () => calls('/api/find').map(([, b]) => b);
  page = await open(1);
  assert.doesNotMatch(page.html(), /Find or group/);
  page = await open(9, () => {waiting[3].issuer = waiting[6].issuer = 'de<ploys';});
  assert.match(page.html(), /<details class="finder" >/);
  typed = {text: ' p5. ', order: 'newest'};
  asked.length = 0;
  await page.submit('find-form');
  assert.deepEqual(finds(), [null, [4000000000, 8], [4000000000, 6]].map(after => ({text: 'p5.', ending: false, after})));
  assert.deepEqual(page.rows(), ['p5']);
  assert.ok(page.html().includes(shownText('p5')));
  assert.match(page.html(), /At least 1 found: “p5.”\./);
  assert.match(page.html(), /<details class="finder" open>/);
  assert.match(page.html(), /name="text"[^>]* value="p5."/);
  assert.equal(page.nodes.focused, 'found');
  // Only the whole list can be declined whole.
  assert.doesNotMatch(page.html(), /data-action="reject-all"/);
  await page.press('more');
  assert.deepEqual(page.rows(), ['p5']);
  assert.match(page.html(), />1 found: /);
  // It stays narrowed after a refresh and after an answer, and says when nothing is left.
  await page.press('refresh');
  assert.deepEqual(page.rows(), ['p5']);
  vm.runInContext(`authenticate = async intent => {sent(intent); return {state: 'rejected'};}`,
    Object.assign(page.context, {sent: intent => {waiting = waiting.filter(p => p.proposal_id !== intent.proposal_id);}}));
  await page.press('reject', 'p5');
  assert.deepEqual(page.rows(), []);
  assert.match(page.html(), /Nothing that waits fits\./);
  assert.match(page.html(), /Waiting for your say · 8/);
  asked.length = 0;
  await page.press('look-everywhere');
  assert.equal(finds().length, 0);
  assert.deepEqual(page.rows(), ['p0', 'p1']);
  assert.equal(page.nodes.focused, 'find');
  assert.match(page.html(), /Decline all 8/);
  // Neither words nor an order is the whole list, and an order alone is a search.
  typed = {text: ' ', order: 'newest'};
  await page.submit('find-form');
  assert.equal(finds().length, 0);
  typed = {text: '', order: 'ending'};
  await page.submit('find-form');
  assert.equal(finds()[0].ending, true);
  assert.match(page.html(), /found: Everything, soonest to expire first/);
  assert.match(page.html(), /value="ending" selected/);

  const agentKey = 'f'.repeat(64);
  // An open request becomes a rule that declines it, or all like it, from now on.
  page = await open(1, () => {waiting[0].review.issuer = 'de<ploys';});
  assert.match(page.html(), /<option value="topic">Every “External action for de&lt;ploys” from this agent</);
  for (const [what, days, exact, end] of [['exact', '', true, null], ['topic', '7', false, 7]]) {
    typed = {what, days};
    sent(page, 'rejected', {declined: 2, every_time: true});
    asked.length = 0;
    await page.submit('always-form');
    assert.deepEqual({...calls('/api/auth/finish')[0][1]}, {purpose: 'reject_always', proposal_id: 'p0', exact, days: end});
    assert.equal(page.nodes.notice.textContent, '2 requests declined. From now on, that happens without asking you.');
  }
  const rulesView = () => page.press('view', undefined, {view: 'rules'});
  await rulesView();
  assert.match(page.html(), /A clear place to start/);
  assert.doesNotMatch(page.html(), /Declined every time|accept-again/);
  const like = {...spent, client_key: agentKey, last_used: null, used: 0};
  refusals = [{...like, id: 8, topic: 'purchase', exact: true, until: time + 86400},
    {...like, id: 5, topic: 'external:de<ploys', exact: false, until: null, used: 3, last_used: time - 60}];
  await page.press('refresh');
  const [one, all] = page.html().split('data-id="8"');
  assert.match(one, /A &lt;lamp&gt; \(only exactly this\)<[^]*lamps &lt;co&gt;, USD 75\.00 · A &lt;shop&gt;<br>Until \d[^]*Not used yet/);
  assert.ok(one.includes(new Date((time + 86400) * 1000).toLocaleString()));
  assert.match(all, /Every “External action for de&lt;ploys”<[^]*<p>A &lt;shop&gt;<br>Until you remove it · Declined 3 times, last on /);
  assert.ok(all.includes(new Date((time - 60) * 1000).toLocaleString()));
  assert.doesNotMatch(page.html(), /<shop>|<lamp>|de<ploys/);
  sent(page, 'accepted_again');
  asked.length = 0;
  await page.press('accept-again', '5');
  assert.deepEqual({...calls('/api/auth/finish')[0][1]}, {purpose: 'accept_again', id: 5});
  assert.match(page.nodes.notice.textContent, /^Removed\. If the agent asks again, you’ll see it, unless another of these rules fits\. Nothing was approved\.$/);
  // An expired request can't become one: its button goes with the others.
  page = await open(1);
  const always = {disabled: false};
  page.context.document.querySelectorAll = selector => selector.includes('#always-form button') ? [always] : [];
  vm.runInContext('data.requests[0].expires_at = detail.expires_at = 1; tick()', page.context);
  assert.equal(always.disabled, true);
  // The preview shows how it works.
  page = await openTab(true);
  await page.settle();
  typed = {what: 'exact', days: '1'};
  await page.submit('always-form');
  assert.equal(page.state('data.requests.map(r => r.proposal_id)').join(), 'electronics,limit');
  typed = {what: 'topic', days: ''};
  await page.submit('always-form');
  assert.equal(page.state('data.requests.map(r => r.proposal_id)').join(), 'limit');
  assert.equal(page.state('data.remembered.requests.length'), 0);
  await rulesView();
  assert.match(page.html(), /Every “New rule”[^]*Until you remove it[^]*\(only exactly this\)[^]*Until \d/);
  await page.press('accept-again', 'electronics');
  assert.equal(page.state('data.refusals.map(r => r.id)').join(), 'lamp');

  // The owner sets how long one type waits from a request, and the rest among the rules.
  const waitForms = () => page.html().split('<form id="wait-').slice(1).map(form => ({id: form.split('"')[0], topic: /name="topic" value="(.*?)"/.exec(form)[1],
    label: /<label.*?>(.*?)</.exec(form)[1], times: [...form.split('</form>')[0].matchAll(/<option value="(\d*)" (selected)?>(.*?)</g)].map(m => `${m[1]}${m[2] ? '*' : ''} ${m[3]}`)}));
  const times = ['600 10 minutes', '3600 1 hour', '86400 1 day', '259200 3 days', '604800 7 days', '2592000 30 days'];
  const chosen = (list, s) => list.map(time => time.startsWith(`${s} `) ? time.replace(' ', '* ') : time);
  page = await open(1, () => {waiting[0].review.issuer = 'de<ploys';});
  assert.deepEqual(waitForms(), [{id: 'this', topic: 'external:de&lt;ploys', label: '“External action for de&lt;ploys”, from any agent', times: ['* As long as everything else (1 day)', ...times]}]);
  for (const [topic, seconds, wanted, changed, news] of [
    ['external:de<ploys', '604800', {topic: 'external:de<ploys', seconds: 604800}, 1, 'Saved. It also applies to 1 request that already waited. Nothing was approved.'],
    ['external:de<ploys', '', {topic: 'external:de<ploys', seconds: null}, 0, 'Saved. Nothing was approved.'],
    ['', '600', {topic: null, seconds: 600}, 2, 'Saved. It also applies to 2 requests that already waited. Nothing was approved.']]) {
    if (!topic) await rulesView();
    typed = {topic, seconds};
    sent(page, 'wait_set', {changed});
    asked.length = 0;
    await page.submit(topic ? 'wait-this' : 'wait-others');
    assert.deepEqual({...calls('/api/auth/finish')[0][1]}, {purpose: 'set_wait', ...wanted});
    assert.equal(page.nodes.notice.textContent, news);
  }
  // Each type with its own time is among the rules, even one that the list doesn't offer.
  waits = {others: 259200, topics: [{topic: 'external:de<ploys', seconds: 1800}, {topic: 'purchase', seconds: 600}]};
  await page.press('view', undefined, {view: 'inbox'});
  await page.press('refresh');
  const half = ['600 10 minutes', '1800* 30 minutes', ...times.slice(1)];
  assert.deepEqual(waitForms()[0].times, [' As long as everything else (3 days)', ...half]);
  await rulesView();
  assert.deepEqual(waitForms(), [{id: 'others', topic: '', label: 'Everything else, from any agent', times: chosen(times, 259200)},
    {id: '0', topic: 'external:de&lt;ploys', label: '“External action for de&lt;ploys”, from any agent', times: [' As long as everything else (3 days)', ...half]},
    {id: '1', topic: 'purchase', label: '“One-time purchase”, from any agent', times: [' As long as everything else (3 days)', ...chosen(times, 600)]}]);
  // An exact time reads as it is, so that two choices never look the same.
  assert.deepEqual([86399, 90, 90000, 172800, 176400].map(s => page.state(`lasting(${s})`)),
    ['23 hours 59 minutes 59 seconds', '1 minute 30 seconds', '25 hours', '2 days', '2 days 1 hour']);
  // What a changed rule adds waits, so each such rule says until when, and has a way back.
  const limit = total => ({kind: 'spend_limit', merchant: 'a <shop>', currency: 'USD', total_minor: total, requirements: 'Any'});
  const starts = time + 172800, start = new Date(starts * 1000).toLocaleString();
  page = await open(1, () => {
    rules = [{id: 'plain', version: 1, rule: {}, review: limit('100'), change: null},
      {id: 'more', version: 2, rule: {}, review: limit('9000'), change: {from: starts, new: false, before: limit('5000'), to: 1}},
      {id: 'lost', version: 2, rule: {}, review: limit('9100'), change: {from: starts, new: false, before: null}},
      {id: 'new', version: 1, rule: {}, review: limit('700'), change: {from: starts, new: true, before: null}},
      {id: 'brief', version: 2, rule: null, review: null, change: {from: starts, new: true, before: null, to: 0}},
      {id: 'gone', version: 3, rule: null, review: null, change: {from: starts, new: false, before: {kind: 'require_confirmation', category: '<toys>'}}},
      {id: 'gone too', version: 3, rule: null, review: null, change: {from: starts, new: false, before: null}}];
    waiting[0].review = {kind: 'rule_edit', title: 'More', rule_id: 'more', expected_version: 2, before: limit('1'), after: limit('2'), effect: 'Change it.'};
  });
  assert.match(page.html(), /What this takes away counts at once\. What it adds starts 2 days after your yes, and you can stop it until then\./);
  // An earlier change of the same rule that waits longer is the one that counts.
  const [shorter, until] = [page.state('data.rule_delay'), page.state('data.rules[1].change')];
  for (const [seconds, from, says] of [[3600, starts, `starts ${start}, with the change before it, and`], [0, starts, `starts ${start}, with the change before it, and`],
    [3600, time + 3000, 'starts 1 hour after your yes, and'], [0, time - 5, null]]) {
    shorter.seconds = seconds; until.from = from;
    page.context.render();
    assert.equal(page.html().includes('What it adds'), Boolean(says));
    if (says) assert.ok(page.html().includes(`What it adds ${says}`), `${seconds} ${from}`);
  }
  shorter.seconds = 172800; until.from = starts;
  // The news says when, only where something waits.
  for (const [from, news] of [[starts, `The rule is changed. What it takes away counts now, and what it adds starts ${start}.`], [null, 'Your exact rule change is now active.']]) {
    sent(page, 'committed', {allows_more_from: from});
    await page.press('approve', 'p0');
    assert.equal(page.nodes.notice.textContent, news);
  }
  await rulesView();
  const tiles = Object.fromEntries(page.html().split('<article class="tile">').slice(1).map(tile => tile.split('</article>')[0]).map(tile => [/version">(.*?) ·/.exec(tile)[1], tile]));
  assert.doesNotMatch(tiles.plain, /until|put-back|As it was/);
  for (const [id, says, button] of [['more', 'You changed this rule. What it takes away already counts, and what it adds still needs your yes', 'Put it back'],
    ['lost', 'You changed this rule. What it takes away already counts, and what it adds still needs your yes', 'Put it back'],
    ['new', 'This rule is new. What it allows still needs your yes', 'Remove it again'],
    ['gone', 'You removed this rule. What it kept back still needs your yes', 'Put it back'], ['gone too', 'You removed this rule. What it kept back still needs your yes', 'Put it back']]) {
    assert.ok(tiles[id].includes(`<strong>${says}, until ${start}.</strong>`), id);
    assert.match(tiles[id], new RegExp(`data-action="put-back" data-id="${id}"[^>]*>${button}, with passkey<`));
  }
  // A rule that was added and removed again has nothing to go back to.
  assert.ok(tiles.brief.includes(`<strong>You removed this rule. What it kept back still needs your yes, until ${start}.</strong>`));
  assert.doesNotMatch(tiles.brief, /put-back|As it was/);
  assert.match(tiles.more, /Up to USD 90\.00[^]*<summary>As it was before<[^]*Up to USD 50\.00/);
  assert.match(tiles.lost, /<summary>As it was before<[^]*The earlier text is unavailable here\./);
  assert.doesNotMatch(tiles.new + tiles.gone, /As it was before/);
  assert.match(tiles.gone, /Always ask first\.[^]*&lt;toys&gt; purchases/);
  assert.match(tiles['gone too'], /A removed rule/);
  assert.doesNotMatch(page.html(), /<shop>|<toys>|No rule</);
  sent(page, 'put_back');
  asked.length = 0;
  await page.press('put-back', 'more');
  assert.deepEqual({...calls('/api/auth/finish')[0][1]}, {purpose: 'put_rule_back', rule_id: 'more', version: 2, to: 1});
  assert.equal(page.nodes.notice.textContent, 'The rule is as it was before the change. Nothing was approved.');
  // The owner sets how long that is. A shorter time waits too, and the page says so.
  const delays = () => [...page.html().split('id="delay-time"')[1].split('</select>')[0].matchAll(/<option value="(\d+)" (selected)?>(.*?)</g)].map(m => `${m[1]}${m[2] ? '*' : ''} ${m[3]}`);
  const offered = ['0 At once', '3600 1 hour', '86400 1 day', '172800 2 days', '604800 7 days', '2592000 30 days'];
  assert.deepEqual(delays(), chosen(offered, 172800));
  assert.doesNotMatch(page.html(), /it is still/);
  for (const [seconds, from, news] of [['0', starts, `Saved. The shorter time starts ${start}.`], ['604800', null, 'Saved. It counts for each change from now on.']]) {
    typed = {seconds};
    sent(page, 'rule_delay_set', {from});
    asked.length = 0;
    await page.submit('delay-form');
    assert.deepEqual({...calls('/api/auth/finish')[0][1]}, {purpose: 'set_rule_delay', seconds: Number(seconds)});
    assert.equal(page.nodes.notice.textContent, news);
  }
  delay = {seconds: 172800, next: {seconds: 7200, from: starts}};
  await page.press('refresh');
  assert.ok(page.html().includes(`<p>Until ${start}, it is still 2 days.</p>`));
  assert.deepEqual(delays(), ['0 At once', '3600 1 hour', '7200* 2 hours', ...offered.slice(2)]);
  // A shorter one can be taken back to a time that isn't on the usual list.
  delay = {seconds: 5400, next: {seconds: 3600, from: starts}};
  await page.press('refresh');
  assert.deepEqual(delays(), ['0 At once', '3600* 1 hour', '5400 1 hour 30 minutes', ...offered.slice(2)]);
  // Two requests to revoke tell apart by the permission.
  page = await open(1, () => {waiting[0].review = {kind: 'grant_revoke', title: 'Revoke a permission', grant_id: '1234567<' + 'a'.repeat(50) + 'wxyz', target: {}, effect: 'Revoke it.'};});
  assert.match(page.html(), /<small>Only the permission 1234567&lt;…wxyz · /);
  // Without a wait, a request says nothing of one. With native rings, there is none to set.
  for (const none of [{seconds: 0, next: null}, undefined]) {
    page = await open(1, () => {delay = none; waiting[0].review = {kind: 'rule_add', title: 'New', rule_id: 'n', before: null, after: limit('2'), effect: 'Add it.'};});
    assert.match(page.html(), /data-action="approve"/);
    assert.doesNotMatch(page.html(), /What it adds starts/);
    await rulesView();
    assert.equal(page.html().includes('<form id="delay-form"'), Boolean(none));
  }
  // The preview shows it too, there and back.
  page = await openTab(true);
  await page.settle();
  const held = () => page.state(`data.rules.map(r => r.id + ' ' + r.version + ' ' + (r.rule.total_minor || r.rule.max_total_minor || '') + ' ' + Boolean(r.change)).join()`);
  await page.press('select', 'limit');
  await page.press('approve', 'limit');
  await page.press('select', 'electronics');
  await page.press('approve', 'electronics');
  assert.equal(held(), 'amazon-limit 2 8000 true,electronics-confirm 1  true');
  await rulesView();
  await page.press('put-back', 'amazon-limit');
  await page.press('put-back', 'electronics-confirm');
  assert.equal(held(), 'amazon-limit 3 5000 false');
  for (const [seconds, now, next] of [['0', 172800, 0], ['604800', 604800, undefined]]) {
    typed = {seconds};
    await page.submit('delay-form');
    assert.deepEqual([page.state('data.rule_delay.seconds'), page.state('data.rule_delay.next?.seconds')], [now, next]);
  }
  // How long is left reads well for minutes and for weeks.
  page = await open(1);
  for (const [left, says] of [[1, '0:01'], [3599, '59:59'], [3600, '1 hour'], [7199, '1 hour'], [7200, '2 hours'], [86399, '23 hours'], [86400, '1 day'], [86401, '24 hours'], [172799, '47 hours'], [172800, '2 days'], [2592000, '30 days']]) {
    vm.runInContext(`{const until = Math.floor(serviceTime() / 1000) + ${left}; detail.expires_at = until; tick();}`, page.context);
    assert.equal(page.nodes.expiry.textContent, `Expires in ${says}`);
    assert.equal(page.nodes.expiry.title, new Date(page.state('detail.expires_at') * 1000).toLocaleString());
  }
  // In the preview, a time can be set and taken back, and a rule change leaves the other requests.
  page = await openTab(true);
  await page.settle();
  for (const [topic, seconds, after] of [['', '259200', '259200 '], ['purchase', '600', '259200 purchase 600'], ['purchase', '3600', '259200 purchase 3600'], ['purchase', '', '259200 ']]) {
    typed = {topic, seconds};
    await page.submit('wait-this');
    assert.equal(page.state(`data.waits.others + ' ' + data.waits.topics.map(w => w.topic + ' ' + w.seconds).join()`), after);
    // As in the service, what already waits gets the new time, counted from its arrival.
    const own = {purchase: Number(topic && seconds) || 259200, rule_add: 259200, rule_edit: 259200};
    assert.equal(page.state('data.requests.map(r => r.review.kind + " " + (r.expires_at - r.arrived)).join()'),
      Object.entries(own).map(([kind, waits]) => `${kind} ${waits}`).join());
  }
  assert.match(page.html(), /amazon\.com, USD 75\.00 · Your personal agent[^]*Only the rule electronics-confirm · [^]*amazon\.com, up to USD 80\.00, rule amazon-limit · /);
  // A muted request gets the new time as well, and one that has ended stays ended.
  const left = page.state('data.requests')[0], shown = page.state('data');
  left.expires_at = 5;
  await page.press('view', undefined, {view: 'agents'});
  await page.press('mute', 'fictional-preview-agent');
  await page.press('view', undefined, {view: 'rules'});
  typed = {topic: '', seconds: '600'};
  await page.submit('wait-others');
  assert.equal(shown.muted.map(r => r.expires_at === 5 ? 'ended' : r.expires_at - r.arrived).join(), 'ended,600,600');
  left.expires_at = shown.muted[1].expires_at;
  await page.press('view', undefined, {view: 'agents'});
  await page.press('unmute', 'fictional-preview-agent');
  await page.press('view', undefined, {view: 'inbox'});
  await page.press('select', 'limit');
  await page.press('approve', 'limit');
  assert.equal(page.state('data.requests.map(r => r.proposal_id)').join(), 'lamp,electronics');
  await page.press('view', undefined, {view: 'passkeys'});
  typed = {label: 'Backup'};
  await page.submit('add-passkey');
  assert.equal(page.state('data.requests.length'), 2);
  // With native rings, there is no queue, and so no time to set.
  page = await open(1, () => {waits = undefined;});
  assert.match(page.html(), /data-action="approve"/);
  assert.deepEqual(waitForms(), []);
  await rulesView();
  assert.deepEqual(waitForms(), []);

  // A group is one agent and one type. Its button shows it, or declines all of it.
  page = await open(9, () => {waiting[3].issuer = waiting[6].issuer = 'de<ploys';});
  assert.match(page.html(), /External action for de&lt;ploys · An agent<\/button> .*Decline 2</);
  await page.press('look', '1');
  assert.deepEqual(finds().at(-1), {text: '', client_key: agentKey, topic: 'external:de<ploys', ending: false, after: [4000000000, 8]});
  assert.deepEqual(page.rows(), ['p3']);
  assert.match(page.html(), /found: External action for de&lt;ploys · An &lt;agent&gt;\./);
  await page.press('more');
  assert.deepEqual(page.rows(), ['p3', 'p6']);
  const intents = [];
  vm.runInContext(`authenticate = async intent => {sent(intent); return {state: 'rejected', declined: 2};}`,
    Object.assign(page.context, {sent: intent => intents.push(JSON.parse(JSON.stringify(intent)))}));
  await page.press('reject-group', '1');
  assert.deepEqual(intents, [{purpose: 'reject_waiting', client_key: agentKey, topic: 'external:de<ploys', through: 9, list: '1.0'}]);
  // All that show can be picked at once.
  await page.press('more');
  await page.press('pick-shown');
  assert.equal(page.nodes.focused, 'reject-picked');
  await page.press('reject-picked');
  assert.deepEqual(intents[1], {purpose: 'reject_selected', proposal_ids: ['p3', 'p6']});
  // Never more than one passkey check may decline.
  vm.runInContext('data.requests = Array.from({length: 501}, (_, i) => ({...data.requests[0], proposal_id: `q${i}`})); render()', page.context);
  assert.match(page.html(), /Pick the 500 shown/);
  await page.press('pick-shown');
  assert.equal(page.state('picked.size'), 500);
  // From the agents, to what one of them asks. Nothing is picked any more.
  await page.press('view', undefined, {view: 'agents'});
  await page.press('look-agent', agentKey);
  assert.deepEqual(page.rows(), ['p0', 'p1']);
  assert.equal(page.state('picked.size'), 0);
  agents[0].muted_until = 4000000000;
  await page.press('view', undefined, {view: 'agents'});
  await page.press('refresh');
  assert.doesNotMatch(page.html(), /look-agent/);

  // A list that changed since loads again. A search that fails doesn't look like an empty one.
  page = await open(9);
  typed = {text: 'p5.', order: 'newest'};
  let changes = 0;
  vm.runInContext('const ask = api; api = async (path, body) => {if (path === "/api/find") change(); return ask(path, body);}',
    Object.assign(page.context, {change: () => {if (++changes === 2) revision = 2;}}));
  await page.submit('find-form');
  assert.deepEqual(page.rows(), ['p5']);
  assert.equal(calls('/api/dashboard').length, 3);
  failing = '/api/find';
  await page.press('refresh');
  assert.match(page.html(), /Your Signet didn’t load/);
  failing = null;
  await page.press('refresh');
  assert.deepEqual(page.rows(), ['p5']);
  // Signing out forgets what was looked for.
  await page.signOut();
  assert.doesNotMatch(page.html(), /p5/);
  signedIn = true;
  await page.press('refresh', undefined, {gone: true});
  assert.deepEqual(page.rows(), ['p0', 'p1']);
  process.exitCode = 0;
})().catch(error => {console.error(error); process.exitCode = 1;});
