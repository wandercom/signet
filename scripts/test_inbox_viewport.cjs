// Open the real owner page in Chrome, at a desktop and a phone size, and check
// that selecting a request far down a long list brings its review into view. Then check
// that an unconfirmed sign-out hides the requests in a second tab and after a reload.
// Uses made-up requests, no credentials and no package. Set CHROME to choose the browser.
// It serves the page without the owner service's security headers, which the Rust tests cover.
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const assets = path.join(__dirname, '../crates/signet/src/authority/owner/assets');
const COUNT = 128;
const digest = '1234abcd'.repeat(8);
const requests = Array.from({length: COUNT}, (_, i) => ({
  proposal_id: `p${i}`, client_key: 'f'.repeat(64), agent_label: 'An agent', expires_at: 4000000000,
  review: {kind: 'external', title: `Request ${i}`, request_digest: digest}}));

// Runs in Chrome, around the owner page in a frame of the wanted size.
async function drive() {
  const check = (ok, what) => {if (!ok) throw new Error(what);};
  const until = async (test, what) => {
    for (let i = 0; i < 200; i++) {if (test()) return; await new Promise(done => setTimeout(done, 50));}
    throw new Error(`timed out: ${what}`);
  };
  const results = [];
  for (const [name, width, height] of [['desktop', 1280, 720], ['phone', 390, 664]]) {
    const frame = document.createElement('iframe');
    frame.width = width; frame.height = height; frame.src = '/';
    document.body.replaceChildren(frame);
    const page = () => frame.contentDocument;
    const title = () => page()?.getElementById('review-title');
    const visible = element => {
      const {top, bottom} = element.getBoundingClientRect();
      return top >= 0 && bottom <= frame.contentWindow.innerHeight;
    };
    const at = what => `${name}: ${what}`;
    await until(() => title()?.textContent === 'Request 0', at('the inbox opens'));
    check(frame.contentWindow.innerWidth === width, at('the frame has the wanted width'));
    const last = page().querySelector('[data-id="p120"]');
    last.scrollIntoView({block: 'center', behavior: 'instant'});
    if (name === 'desktop') check(!visible(title()), at('the review starts out of view'));

    last.click();
    check(title().textContent.startsWith('Opening the request'), at('the loading state shows at once'));
    check(visible(title()), at('the loading state is in view'));
    check(!page().querySelector('[data-action="approve"],[data-action="reject"]'), at('no decision while loading'));
    check(!page().body.textContent.includes('The text of p0.'), at('no earlier text while loading'));

    await until(() => title()?.textContent === 'Request 120', at('the review loads'));
    check(visible(title()), at('the review is in view'));
    check(page().activeElement === title(), at('the review has the focus'));
    check(page().body.textContent.includes('The text of p120.'), at('the review shows its own text'));
    check(page().querySelector('[data-action="approve"]').dataset.id === 'p120', at('the button names the request'));

    page().querySelector('.refresh').click();
    await until(() => title()?.textContent === 'Request 120' && page().activeElement !== page().body, at('the refresh ends'));
    check(page().activeElement === page().querySelector('.refresh'), at('Refresh keeps the focus'));

    // Picking a request doesn't open it, and the button to decline the picked ones shows.
    const fits = () => page().documentElement.scrollWidth <= frame.contentWindow.innerWidth;
    const pick = page().querySelector('[data-pick="p0"]'), decline = page().getElementById('reject-picked');
    pick.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
    const {left, top, width: wide, height: high} = pick.getBoundingClientRect();
    check(page().elementFromPoint(left + wide / 2, top + high / 2) === pick, at('nothing covers the checkbox'));
    check(!decline.offsetHeight, at('nothing is picked yet'));
    pick.click();
    check(decline.offsetHeight > 0 && decline.textContent === 'Decline 1 picked', at('the picked request counts'));
    check(title().textContent === 'Request 120', at('picking opens nothing'));
    check(fits(), at('the inbox fits the width'));
    // So does the form that turns the open request into a rule, which stays folded.
    const always = page().querySelector('.always'), what = page().getElementById('always-what');
    check(!what.checkVisibility(), at('the rule form starts folded'));
    always.open = true;
    check(what.checkVisibility() && fits(), at('the rule form fits the width'));
    const wait = page().getElementById('wait-this-time');
    check(!wait.checkVisibility(), at('the time to wait starts folded'));
    wait.closest('details').open = true;
    check(wait.checkVisibility() && fits(), at('the time to wait fits the width'));
    // Finding and grouping stay folded until they are wanted.
    const finder = page().querySelector('.finder'), words = page().getElementById('find-text');
    check(!words.checkVisibility(), at('the finder starts folded'));
    finder.open = true;
    check(words.checkVisibility() && page().querySelectorAll('[data-action="reject-group"]').length === 40, at('the finder opens'));
    check(fits(), at('the groups fit the width'));
    const list = finder.querySelector('ul');
    check(list.scrollHeight > list.clientHeight && list.clientHeight < frame.contentWindow.innerHeight / 2, at('many groups stay in a short list'));
    words.value = 'Request 12';
    finder.querySelector('form').requestSubmit();
    await until(() => title()?.textContent === 'Request 12' && page().activeElement?.id === 'found', at('the search ends'));
    check(page().querySelectorAll('[data-pick]').length === 9 && fits(), at('the search shows what it found'));
    page().querySelector('[data-action="look-everywhere"]').click();
    await until(() => title()?.textContent === 'Request 0' && page().activeElement?.id === 'find', at('the whole list comes back'));
    const back = page().querySelectorAll('[data-action="take-back"]');
    check(back.length === 2 && back[1].offsetHeight > 0 && fits(), at('the approvals to take back fit the width'));
    page().querySelector('.nav [data-view="agents"]').click();
    page().querySelector('[data-action="block-review"]').click();
    for (const action of ['stop', 'mute', 'block', 'forget', 'forget-all', 'resume', 'undo']) {
      const button = page().querySelector(`[data-action="${action}"]`);
      check(Boolean(button?.offsetHeight) === !['resume', 'undo'].includes(action), at(`the ${action} button`));
    }
    check(fits(), at('the agents fit the width'));
    // Another device's font can be wider.
    const wider = page().createElement('style');
    wider.textContent = '.tile button { letter-spacing: .1em; }';
    page().head.append(wider);
    check(fits(), at('the agents fit the width in a wider font'));
    page().querySelector('.nav [data-view="rules"]').click();
    check(page().querySelectorAll('[data-action="accept-again"]').length === 2 && fits(), at('the declined rules fit the width'));
    check(page().querySelectorAll('[id^="wait-"] select').length === 2 && fits(), at('the times to wait fit the width'));
    const waiting = [...page().querySelectorAll('[data-action="put-back"]')];
    check(waiting.length === 3 && waiting.every(b => b.offsetHeight) && page().getElementById('delay-time').offsetHeight > 0 && fits(), at('the changes that wait fit the width'));
    results.push(name);
  }

  // Two tabs of the same browser share its storage, as these two frames do.
  const tabs = [0, 1].map(() => Object.assign(document.createElement('iframe'), {width: 390, height: 664, src: '/'}));
  document.body.replaceChildren(...tabs);
  const shows = (tab, text) => Boolean(tab.contentDocument?.body?.textContent.includes(text));
  const shown = tab => shows(tab, 'The text of p0.');
  const hides = tab => shows(tab, 'You may still be signed in.') && !shows(tab, 'Request 0') && !shown(tab);
  await until(() => tabs.every(shown), 'both tabs open');
  tabs[0].contentDocument.getElementById('sign-out').click();
  await until(() => tabs.every(hides), 'an unconfirmed sign-out hides both tabs');
  check(tabs[0].contentDocument.activeElement.id === 'sign-out-again', 'Sign out again has the focus');
  tabs[1].contentWindow.stale = true;
  tabs[1].contentWindow.location.reload();
  await until(() => !tabs[1].contentWindow.stale && hides(tabs[1]), 'a reload keeps them hidden');
  tabs[1].contentDocument.querySelector('[data-action="show"]').click();
  await until(() => tabs.every(shown), 'they come back when asked for');
  results.push('tabs');
  return results;
}

const json = (response, value) => {
  response.setHeader('Content-Type', 'application/json');
  response.end(JSON.stringify(value));
};
let finish;
const outcome = new Promise(resolve => {finish = resolve;});
const server = http.createServer(async (request, response) => {
  let text = '';
  for await (const chunk of request) text += chunk;
  const file = {'/': ['index.html', 'text/html'], '/app.js': ['app.js', 'text/javascript'], '/app.css': ['app.css', 'text/css']}[request.url];
  if (file) {
    response.setHeader('Content-Type', `${file[1]}; charset=utf-8`);
    response.end(fs.readFileSync(path.join(assets, file[0])));
  } else if (request.url === '/test') {
    response.setHeader('Content-Type', 'text/html; charset=utf-8');
    response.end(`<!doctype html><body><script>(${drive})().then(sizes => ({sizes}), error => ({error: String(error)}))
      .then(result => fetch('/result', {method: 'POST', body: JSON.stringify(result)}));</script></body>`);
  } else if (request.url === '/result') {
    response.end();
    finish(JSON.parse(text));
  } else if (request.url === '/api/session') {
    json(response, {authenticated: true, enrolled: true, csrf: 'c'});
  } else if (request.url === '/api/logout') {
    response.statusCode = 502;
    response.end();
  } else if (request.url === '/api/dashboard') {
    const rule = {kind: 'require_confirmation', category: 'a-long-category'.repeat(12)}, from = 4000000000;
    json(response, {waiting: COUNT, requests, rule_delay: {seconds: 172800, next: {seconds: 3600, from}},
      rules: [{new: true, before: null}, {new: false, before: rule}, {new: false, before: rule}].map((change, i) => (
        {id: `${i}${'long-rule-name'.repeat(12)}`, version: 1, rule: i < 2 ? rule : null, review: null, change: {...change, from}})), passkeys: [], policy_revision: 1, next: null,
      newest: COUNT, stopped: false, groups: {more: false, groups: Array.from({length: 40}, (_, i) => ({client_key: 'f'.repeat(64),
        agent_label: 'An agent', topic: `external:${'a-long-issuer-name'.repeat(5)}${i}`, waiting: 3}))},
      waits: {others: 86400, topics: [{topic: `external:${'issuer'.repeat(20)}`, seconds: 600}]},
      refusals: [true, false].map((exact, id) => ({...requests[0], id, exact, topic: `external:${'issuer'.repeat(20)}`, until: null, used: 12, last_used: 1800000000})),
      undo: [], remembered: {more: true, requests: requests.slice(0, 2).map(r => ({...r, until: 4000000000}))},
      uncollected: {more: true, requests: requests.slice(0, 2).map(r => ({...r, until: 4000000000}))}, agents: [{client_key: 'f'.repeat(64), agent_label: 'An agent',
        waiting: COUNT, newest: COUNT, blocked: false, muted_until: null}]});
  } else if (request.url === '/api/find') {
    const {text: words} = JSON.parse(text);
    json(response, {policy_revision: 1, after: null, requests: requests.filter(r => r.review.title.includes(words))});
  } else if (request.url === '/api/request') {
    const found = requests.find(p => p.proposal_id === JSON.parse(text).proposal_id);
    // Slow enough that the loading state is painted.
    setTimeout(() => json(response, {...found, review: {...found.review, issuer: 'agent',
      effect: 'Sign once.', document: `The text of ${found.proposal_id}.`}}), 300);
  } else {
    response.statusCode = 404;
    response.end();
  }
});

server.listen(0, '127.0.0.1', () => {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'signet-inbox-'));
  const chrome = spawn(process.env.CHROME || 'google-chrome', ['--headless=new', '--no-first-run',
    '--disable-gpu', `--user-data-dir=${profile}`, '--window-size=1400,1000',
    `http://127.0.0.1:${server.address().port}/test`], {stdio: ['ignore', 'ignore', 'pipe'], detached: true});
  let log = '';
  chrome.stderr.on('data', chunk => {log += chunk;});
  chrome.on('error', error => finish({error: `Chrome did not start: ${error.message}`}));
  chrome.on('exit', code => finish({error: `Chrome stopped with ${code}\n${log}`}));
  const timer = setTimeout(() => finish({error: `no result in 60 seconds\n${log}`}), 60_000);
  outcome.then(result => {
    clearTimeout(timer);
    // Chrome's helpers can still be writing here for a moment. A temporary folder
    // left behind says nothing about the page, so it never fails the test.
    const clean = () => fs.rm(profile, {recursive: true, force: true, maxRetries: 10, retryDelay: 200}, () => {});
    if (chrome.pid === undefined || chrome.exitCode !== null || chrome.signalCode !== null) clean();
    else {
      chrome.once('exit', clean);
      process.kill(-chrome.pid, 'SIGKILL');
    }
    chrome.stderr.destroy();
    server.close();
    server.closeAllConnections();
    assert.deepEqual(result, {sizes: ['desktop', 'phone', 'tabs']});
    console.log('The selected review comes into view at desktop and phone sizes, and an unconfirmed sign-out hides every tab.');
  }).catch(error => {console.error(error); process.exitCode = 1;});
});
