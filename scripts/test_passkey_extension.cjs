// Exercise the Chromium extension's own scripts without a browser. The page is
// played by this file: it can post any message a hostile page could.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = name =>
  fs.readFileSync(path.join(__dirname, '../extensions/passkey-chromium', name), 'utf8');
const ORIGIN = 'https://shop.example';
const CHANNEL = 'signet-passkey';
const plain = value => JSON.parse(JSON.stringify(value));

function event() {
  const listeners = [];
  return { addListener: fn => listeners.push(fn), fire: (...args) => listeners.forEach(fn => fn(...args)) };
}

function fakePort(extra = {}) {
  const port = { sent: [], closed: false, onMessage: event(), onDisconnect: event(), ...extra };
  port.postMessage = message => port.sent.push(plain(message));
  port.disconnect = () => { port.closed = true; };
  return port;
}

// A page element, as far as the notices need one. `shown` is what is on screen.
function element(shown) {
  const node = { style: {}, children: [], listeners: {}, textContent: '' };
  node.setAttribute = () => {};
  node.attachShadow = () => node;
  node.append = (...items) => node.children.push(...items);
  node.addEventListener = (type, fn) => { node.listeners[type] = fn; };
  node.remove = () => { if (shown.includes(node)) shown.splice(shown.indexOf(node), 1); };
  return node;
}

// The three scripts joined up, with everything around them synthetic: the page,
// the browser's own prompt, the service worker's life and the local program.
// Nothing arrives until `step` lets it, so a call can be interrupted anywhere.
// `program` is what the local program does with its end of the connection.
function chain(program) {
  const way = []; // what is on its way, oldest first
  const timers = [];
  const ports = []; // every end of every connection, with who holds it
  const listeners = []; // page.js first, then bridge.js
  const shown = [];
  const seen = { prompts: 0, phone: 0 }; // what the person is asked, and where
  let now = 1_000_000;
  let onConnect = null; // the running service worker's, if one runs
  let removed = false; // the extension is gone, and what it left in the page is on its own
  let reason; // what the browser reports about a connection that closed

  // Two ends of a connection. A message sent before it closes still arrives.
  function connection(near, far, extra = {}) {
    const ends = [near, far].map(holder => ({ holder, closed: false, onMessage: event(), onDisconnect: event() }));
    ends.forEach((end, n) => {
      const other = ends[1 - n];
      end.postMessage = message => {
        if (end.closed) throw new Error('Attempting to use a disconnected port object');
        const body = plain(message);
        way.push(() => { if (!other.closed) other.onMessage.fire(body); });
      };
      end.disconnect = why => {
        if (end.closed) return;
        end.closed = true;
        way.push(() => {
          if (other.closed) return;
          other.closed = true;
          reason = typeof why === 'string' ? { message: why } : undefined;
          other.onDisconnect.fire();
          reason = undefined;
        });
      };
      ports.push(end);
    });
    Object.assign(ends[1], extra);
    return ends;
  }
  const drop = (holder, why) => ports.filter(end => end.holder === holder).forEach(end => end.disconnect(why));

  function startWorker() {
    onConnect = event();
    vm.runInNewContext(source('background.js'), {
      URL, crypto: { randomUUID: () => 'id' }, navigator: {},
      chrome: { runtime: {
        onConnect,
        get lastError() { return reason; },
        connectNative() {
          const [near, far] = connection('worker', 'program');
          program(far, seen);
          return near;
        },
      } },
    });
  }

  const window = {
    location: { origin: ORIGIN },
    addEventListener: (type, fn) => listeners.push(fn),
    postMessage: data => {
      const body = plain(data);
      way.push(() => listeners.forEach(fn => fn({ source: window, origin: ORIGIN, data: body })));
    },
  };
  window.top = window;
  class CredentialsContainer {
    async create() { seen.prompts++; return 'browser'; }
    async get() { seen.prompts++; return 'browser'; }
  }
  const everywhere = {
    window, DOMException, btoa, atob,
    Date: { now: () => now },
    navigator: { userActivation: { hasBeenActive: true } },
    setTimeout: (fn, ms) => { const timer = { at: now + ms, fn }; timers.push(timer); return timer; },
    clearTimeout: timer => { if (timers.includes(timer)) timers.splice(timers.indexOf(timer), 1); },
  };
  vm.runInNewContext(source('page.js'), {
    ...everywhere, CredentialsContainer, PublicKeyCredential: class {},
    AuthenticatorAssertionResponse: class {}, AuthenticatorAttestationResponse: class {},
  });
  vm.runInNewContext(source('bridge.js'), {
    ...everywhere,
    document: { createElement: () => element(shown), body: { append: node => shown.push(node) } },
    chrome: { runtime: { connect({ name }) {
      if (removed) throw new Error('Extension context invalidated.');
      const [near, far] = connection('bridge', 'worker', {
        name, sender: { tab: { id: 1 }, frameId: 0, origin: ORIGIN, url: `${ORIGIN}/login` },
      });
      way.push(() => {
        if (far.closed) return;
        if (!onConnect) startWorker(); // the browser starts it when it is needed
        onConnect.fire(far);
      });
      return near;
    } } },
  });

  const step = () => { const next = way.shift(); if (next) next(); return Boolean(next); };
  const arrive = () => { while (step()); };
  // Time passes with the page too busy for messages to arrive.
  const wait = ms => {
    now += ms;
    for (const timer of timers.filter(({ at }) => at <= now)) {
      if (!timers.includes(timer)) continue;
      timers.splice(timers.indexOf(timer), 1);
      timer.fn();
    }
  };
  startWorker();
  const buffer = new Uint8Array([1]);
  return {
    seen, shown, step, arrive, wait,
    call(type, signal) {
      const publicKey = { challenge: buffer, pubKeyCredParams: [], rp: {}, user: { id: buffer } };
      const call = { ended: null };
      new CredentialsContainer()[type]({ publicKey, signal }).then(
        result => { call.ended = result === 'browser' ? 'browser' : 'credential'; },
        error => { call.ended = error.name; });
      return call;
    },
    stopWorker() { onConnect = null; drop('worker'); },
    removeExtension() { removed = true; onConnect = null; drop('worker'); },
    stopProgram: why => drop('program', why),
    stopBridge() {
      listeners.splice(1, 1);
      for (const end of ports) if (end.holder === 'bridge') end.closed = true;
    },
  };
}

// bridge.js in a page. `say` is a message from a script on the page.
function bridge({ active }) {
  const ports = [];
  const toPage = [];
  const shown = [];
  let listener;
  const window = {
    location: { origin: ORIGIN },
    addEventListener: (type, fn) => { listener = fn; },
    postMessage: (message, target) => {
      assert.equal(target, ORIGIN, 'replies go to this page only');
      toPage.push(plain(message));
    },
  };
  window.top = window;
  vm.runInNewContext(source('bridge.js'), {
    window,
    navigator: { userActivation: { hasBeenActive: active } },
    document: { createElement: () => element(shown), body: { append: node => shown.push(node) } },
    setTimeout: () => 0,
    chrome: { runtime: { connect: () => { const port = fakePort(); ports.push(port); return port; } } },
  });
  const text = node => [node.textContent, ...node.children.map(text)].join(' ');
  const find = (node, label) =>
    node.textContent === label ? node : node.children.map(child => find(child, label)).find(Boolean);
  return {
    ports, toPage, shown,
    say: (type, id) => listener({
      source: window, origin: ORIGIN, data: { channel: CHANNEL, to: 'bridge', id, type, options: {} },
    }),
    screen: () => shown.map(text).join('\n'),
    press: label => shown.map(node => find(node, label)).find(Boolean).listeners.click(),
  };
}

// A page nobody has touched cannot ask the phone for a new passkey or a
// sign-in, even by posting the message itself instead of calling through
// page.js.
{
  for (const type of ['create', 'get']) {
    const page = bridge({ active: false });
    page.say(type, 'a');
    assert.equal(page.ports.length, 0);
    assert.deepEqual(page.toPage.at(-1).reply, { result: 'native' });
    const touched = bridge({ active: true });
    touched.say(type, 'a');
    assert.equal(touched.ports.length, 1);
  }
  // Whether a phone is paired may be asked while the page loads.
  const loading = bridge({ active: false });
  loading.say('status', 'a');
  assert.equal(loading.ports.length, 1);
}

// page.js hands an untouched page's call to the browser at once, with the
// page's own receiver and arguments and without reading the options.
for (const type of ['create', 'get']) {
  for (const active of [false, true]) {
    const posted = [];
    const native = [];
    class CredentialsContainer {
      create(...args) { native.push(['create', this, args]); return 'native'; }
      get(...args) { native.push(['get', this, args]); return 'native'; }
    }
    const window = {
      location: { origin: ORIGIN },
      addEventListener: () => {},
      postMessage: message => posted.push(message.type),
    };
    window.top = window;
    vm.runInNewContext(source('page.js'), {
      window, CredentialsContainer, PublicKeyCredential: class {}, btoa, atob,
      navigator: { userActivation: { hasBeenActive: active } }, setTimeout: () => 0, clearTimeout: () => {},
    });
    const buffer = new Uint8Array([1]);
    const publicKey = {
      challenge: buffer, pubKeyCredParams: [], rp: {}, user: { id: buffer },
    };
    let reads = 0;
    const options = { get publicKey() { reads++; return publicKey; } };
    const container = new CredentialsContainer();
    container[type](options);
    assert.deepEqual(posted, active ? [type] : []);
    assert.equal(native.length, active ? 0 : 1);
    if (!active) {
      assert.equal(reads, 0);
      assert.equal(native[0][0], type);
      assert.equal(native[0][1], container);
      assert.equal(native[0][2][0], options);
    }
  }
}

// page.js in a page that has been used. `reply` answers its latest request.
function page(globals = {}) {
  const posted = [];
  const native = [];
  const clock = { now: 1_000_000 };
  let listener;
  class CredentialsContainer {
    create(...args) { native.push(args); return 'native'; }
    get(...args) { native.push(args); return 'native'; }
  }
  class PublicKeyCredential {
    #browsers = 1; // only on an object the browser made
    get rawId() { return this.#browsers; }
    static async isUserVerifyingPlatformAuthenticatorAvailable() { return false; }
  }
  const window = {
    location: { origin: ORIGIN },
    addEventListener: (type, fn) => { listener = fn; },
    postMessage: message => posted.push(message),
  };
  window.top = window;
  const timers = [];
  vm.runInNewContext(source('page.js'), {
    window, CredentialsContainer, PublicKeyCredential, btoa, atob, DOMException,
    Date: { now: () => clock.now },
    navigator: { userActivation: { hasBeenActive: true } },
    setTimeout: fn => timers.push(fn), clearTimeout: () => {}, ...globals,
  });
  const buffer = new Uint8Array([1]);
  const publicKey = { challenge: buffer, pubKeyCredParams: [], rp: {}, user: { id: buffer } };
  return {
    posted, native, timers, clock, publicKey, PublicKeyCredential,
    container: new CredentialsContainer(),
    available: () => PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(),
    reply: body => listener({
      source: window, data: { channel: CHANNEL, to: 'page', id: posted.at(-1).id, reply: body },
    }),
  };
}

// A site that insists on an extension the phone doesn't have gets the browser,
// with its own options. One that only asks gets the phone.
for (const [extensions, native] of [
  [{ largeBlob: { support: 'required' } }, true],
  [{ credentialProtectionPolicy: 'userVerificationRequired', enforceCredentialProtectionPolicy: true }, true],
  [{ largeBlob: { support: 'preferred' } }, false],
  [{ credProps: true }, false],
]) {
  const { container, publicKey, native: calls, posted } = page();
  const options = { publicKey: { ...publicKey, extensions } };
  container.create(options);
  assert.equal(calls.length, native ? 1 : 0);
  assert.equal(posted.length, native ? 0 : 1);
  if (native) assert.equal(calls[0][0], options);
}

// The phone signs with passkeys and answers when it can. A call that also takes
// other credentials, or wants an answer at once, stays with the browser.
for (const [extra, native] of [
  [{ password: true }, true],
  [{ federated: { providers: ['https://id.example'] } }, true],
  [{ identity: { providers: [] } }, true],
  [{ otp: { transport: ['sms'] } }, true],
  [{ digital: { requests: [] } }, true],
  [{ uiMode: 'immediate' }, true],
  [{ uiMode: 'passive' }, true],
  [{ mediation: 'immediate' }, true],
  [{ mediation: 'conditional' }, true],
  [{ password: false, uiMode: 'active', mediation: 'optional' }, false],
  [{ mediation: 'required' }, false],
]) {
  const { container, publicKey, native: calls, posted } = page();
  const options = { publicKey, ...extra };
  container.get(options);
  assert.equal(calls.length, native ? 1 : 0, JSON.stringify(extra));
  assert.equal(posted.length, native ? 0 : 1, JSON.stringify(extra));
  if (native) assert.equal(calls[0][0], options);
}

const pageChecks = (async () => {
  // The credential a page receives is not the browser's own object. Reading it
  // works; a getter taken from the browser's prototype does not.
  {
    const { container, publicKey, reply, PublicKeyCredential } = page({
      AuthenticatorAssertionResponse: class {},
    });
    const call = container.get({ publicKey });
    const response = { clientDataJSON: 'AQ', authenticatorData: 'AQ', signature: 'AQ' };
    reply({ result: 'credential', credential: { id: 'AQ', rawId: 'AQ', response } });
    const credential = await call;
    assert.ok(credential instanceof PublicKeyCredential);
    assert.deepEqual([...new Uint8Array(credential.rawId)], [1]);
    const { get } = Object.getOwnPropertyDescriptor(PublicKeyCredential.prototype, 'rawId');
    assert.throws(() => get.call(credential), { name: 'TypeError' });
  }

  // A call that has ended, however it ended, leaves no listener on the page's
  // signal. Pages reuse one signal for many calls.
  for (const end of ['credential', 'error', 'native', 'no bridge', 'abort']) {
    const { container, publicKey, reply, timers } = page();
    const listeners = new Set();
    const signal = {
      aborted: false,
      reason: new Error('stopped'),
      addEventListener: (type, fn) => listeners.add(fn),
      removeEventListener: (type, fn) => listeners.delete(fn),
    };
    const call = container.get({ publicKey, signal });
    assert.equal(listeners.size, 1);
    if (end === 'abort') {
      // The browser drops a listener added with `once` when it calls it.
      for (const fn of listeners) { listeners.delete(fn); fn(); }
    } else if (end === 'no bridge') {
      timers.forEach(fn => fn());
    } else {
      reply({ result: end, name: 'NotAllowedError', message: 'm' });
    }
    await call.catch(() => {});
    assert.equal(listeners.size, 0, end);
  }

  // Whether a phone is paired is asked again after a while, not once for as
  // long as the page is open.
  const { available, reply, posted, clock } = page();
  const answer = async paired => {
    const result = available();
    reply({ result: 'status', available: paired });
    return result;
  };
  assert.equal(await answer(true), true);
  assert.equal(await available(), true);
  assert.equal(posted.length, 1, 'asked once for two questions in a row');
  clock.now += 10_000;
  assert.equal(await answer(false), false);
  assert.equal(posted.length, 2);
})();

// There is no phone app, so the extension must not be able to make a passkey
// for a real site.
{
  const manifest = JSON.parse(source('manifest.json'));
  for (const { matches } of manifest.content_scripts) {
    assert.deepEqual(matches, ['http://localhost/*']);
  }
  assert.equal(manifest.host_permissions, undefined);
}

// Nothing about the devices, the relay or the settings reaches the page. The
// person at the computer is told why the call failed.
{
  const page = bridge({ active: true });
  const secret = /Ada|Studio|127\.0\.0\.1|paired|reason/;
  const answer = (type, reply) => {
    const id = `call-${page.ports.length}`;
    page.say(type, id);
    page.ports.at(-1).onMessage.fire(reply);
    const last = page.toPage.at(-1);
    assert.equal(last.id, id);
    return last.reply;
  };
  assert.deepEqual(
    answer('status', { result: 'status', paired: true, new_passkeys: true, device: 'Studio', phones: ["Ada's phone"] }),
    { result: 'status', available: true });
  assert.deepEqual(
    answer('status', { result: 'status', paired: true, new_passkeys: false }),
    { result: 'status', available: false });
  assert.deepEqual(
    answer('get', { result: 'native', reason: 'this computer is not paired with a phone' }),
    { result: 'native' });
  assert.equal(page.screen(), '', 'a call left to the browser says nothing');
  assert.equal(answer('get', { result: 'something new', reason: 'x' }).name, 'NotAllowedError');

  const failed = answer('get', {
    result: 'error', name: 'NotAllowedError', message: 'Could not reach http://127.0.0.1:8787',
  });
  assert.equal(failed.name, 'NotAllowedError');
  assert.match(page.screen(), /127\.0\.0\.1:8787/);
  page.press('Dismiss');
  assert.equal(page.screen(), '');
  assert.equal(answer('get', { result: 'error', name: 'constructor', message: 'm' }).name, 'NotAllowedError');
  assert.equal(
    answer('create', { result: 'error', name: 'InvalidStateError', message: 'm' }).name, 'InvalidStateError');
  assert.deepEqual(
    answer('get', { result: 'credential', credential: { id: 'x' }, note: 'y' }),
    { result: 'credential', credential: { id: 'x' } });

  // While the phone is asked its name is on the screen only, and Cancel
  // closes the connection, which stops the local program.
  const before = page.toPage.length;
  page.say('get', 'waiting');
  const port = page.ports.at(-1);
  port.onMessage.fire({ result: 'pending', phone: "Ada's phone" });
  assert.match(page.screen(), /approve this on Ada's phone/);
  page.press('Cancel');
  assert.ok(port.closed);
  assert.deepEqual(page.toPage.slice(before).map(message => message.received || message.reply.name),
    [true, 'NotAllowedError']);
  assert.doesNotMatch(JSON.stringify(page.toPage), secret);
}

// The extension stopping once a call was passed on fails the call. Before that,
// the browser takes it.
for (const sent of [false, true]) {
  const page = bridge({ active: true });
  page.say('get', 'a');
  const port = page.ports.at(-1);
  assert.equal(port.sent.length, 0, 'page.js has not said it is still waiting');
  if (sent) page.say('send', 'a');
  page.say('send', 'another');
  assert.equal(port.sent.length, sent ? 1 : 0);
  port.onDisconnect.fire();
  const { reply } = page.toPage.at(-1);
  assert.equal(reply.result, sent ? 'error' : 'native');
  if (sent) {
    assert.equal(reply.name, 'NotAllowedError');
    assert.match(page.screen(), /stopped before your phone answered/);
  }
}

// A message the browser refuses to carry was not passed on.
{
  const page = bridge({ active: true });
  page.say('get', 'a');
  page.ports[0].postMessage = () => { throw new Error('closed'); };
  page.say('send', 'a');
  assert.deepEqual(page.toPage.at(-1).reply, { result: 'native' });
}

// background.js. `open` is a connection from a document the browser describes.
function worker() {
  const hosts = [];
  const onConnect = event();
  vm.runInNewContext(source('background.js'), {
    URL, crypto: { randomUUID: () => 'id' }, navigator: {},
    chrome: { runtime: {
      onConnect,
      connectNative: () => { const host = fakePort(); hosts.push(host); return host; },
    } },
  });
  return {
    hosts,
    open(tab, sender = {}) {
      const port = fakePort({
        name: CHANNEL,
        sender: { tab: { id: tab }, frameId: 0, origin: ORIGIN, url: `${ORIGIN}/login`, ...sender },
      });
      onConnect.fire(port);
      port.onMessage.fire({ type: 'get', options: {}, origin: 'https://bank.example' });
      return port;
    },
  };
}

// The origin is the browser's. What the page says it is goes nowhere, and a
// frame or a document whose origin and address disagree is left alone.
{
  const { hosts, open } = worker();
  open(1);
  assert.equal(hosts[0].sent[0].origin, ORIGIN);
  for (const sender of [
    { frameId: 3 }, { tab: undefined }, { origin: undefined }, { origin: 'null' },
    { origin: 'https://bank.example' },
  ]) {
    assert.equal(open(2, sender).sent[0].result, 'native');
  }
  assert.equal(hosts.length, 1);
}

// The local program stopping is no reason to ask again in the browser, whether
// or not it said that the phone has the request. Nor is taking back that it did.
{
  const { hosts, open } = worker();
  for (const replies of [[], [{ result: 'pending', phone: 'P' }]]) {
    const port = open(1);
    replies.forEach(reply => hosts.at(-1).onMessage.fire(reply));
    hosts.at(-1).onDisconnect.fire();
    assert.equal(port.sent.at(-1).result, 'error');
    assert.equal(port.sent.at(-1).name, 'NotAllowedError');
  }
  const answered = open(1);
  hosts.at(-1).onMessage.fire({ result: 'pending', phone: 'P' });
  hosts.at(-1).onMessage.fire({ result: 'native', reason: 'r' });
  hosts.at(-1).onDisconnect.fire();
  assert.deepEqual(answered.sent.map(message => message.result), ['pending', 'error']);
}

// One page, and all pages together, can start only so many local programs. A
// call that ends, either way, makes room.
{
  const { hosts, open } = worker();
  const calls = [1, 1, 1, 1].map(tab => open(tab));
  assert.equal(open(1).sent[0].result, 'native');
  assert.equal(hosts.length, 4);
  calls[0].onDisconnect.fire();
  hosts[1].onMessage.fire({ result: 'native' });
  assert.ok(hosts[0].closed && hosts[1].closed);
  open(1);
  open(1);
  assert.equal(hosts.length, 6);
  assert.equal(open(1).sent[0].result, 'native');
  for (let n = 0; n < 20; n++) open(100 + n);
  assert.equal(hosts.length - 2, 16);
}

// What the local program may do once it has a request. Every one of these that
// takes the request may have passed it on.
const PENDING = { result: 'pending', phone: 'P' };
const ASSERTION = {
  result: 'credential',
  credential: {
    id: 'AQ', rawId: 'AQ',
    response: { clientDataJSON: 'AQ', authenticatorData: 'AQ', signature: 'AQ', attestationObject: 'AQ' },
  },
};
const asks = (...replies) => (end, seen) => end.onMessage.addListener(() => {
  seen.phone++;
  for (const reply of replies) end.postMessage(reply);
});
const handsBack = end => end.onMessage.addListener(() => end.postMessage({ result: 'native', reason: 'r' }));
const ends = why => end => end.disconnect(why);
const MINUTES = 60_000;

const handoverChecks = (async () => {
  const settle = async (run, call) => {
    // Long enough for every limit, whatever is still on its way.
    for (let n = 0; n < 3; n++) {
      run.arrive();
      await new Promise(setImmediate);
      run.wait(10 * MINUTES);
    }
    run.arrive();
    await new Promise(setImmediate);
    return call.ended;
  };

  // Nothing was handed over, and that is certain: the browser takes the call.
  for (const [what, program, interrupt] of [
    ['nothing in the page to ask', asks(ASSERTION), run => run.stopBridge()],
    ['the extension was removed', asks(ASSERTION), run => run.removeExtension()],
    ['the program is not installed', ends('Specified native messaging host not found.')],
    ['the program is not for this extension', ends('Access to the specified native messaging host is forbidden.')],
    ['the program cannot be started', ends('Failed to start native messaging host.')],
    ['the program says it is not for the phone', handsBack],
    // The page is too busy to hear that the extension is there, and gives up
    // on it. What it asked for must not go out afterwards.
    ['the page stopped waiting', asks(PENDING, ASSERTION), run => { run.step(); run.wait(10 * MINUTES); }],
  ]) {
    const run = chain(program);
    const call = run.call('get');
    if (interrupt) interrupt(run);
    assert.equal(await settle(run, call), 'browser', what);
    assert.deepEqual(run.seen, { prompts: 1, phone: 0 }, what);
    assert.equal(run.shown.length, 0, what);
  }

  // The program may have the request, or had it. Whatever happens then, the
  // browser does not ask as well.
  const reached = run => { while (!run.seen.phone) assert.ok(run.step()); };
  const waiting = run => { while (!run.shown.length) assert.ok(run.step()); };
  const exits = run => run.stopProgram('Native host has exited.');
  const breaks = run => run.stopProgram('Error when communicating with the native messaging host.');
  for (const [what, program, stage, interrupt] of [
    ['the program ends without an answer', asks(), reached, exits],
    ['the program is cut off in its answer', asks(), reached, breaks],
    ['the program never answers', asks(), reached, () => {}],
    ['the browser gives no reason', asks(), reached, run => run.stopProgram()],
    ['the service worker stops before any answer', asks(), reached, run => run.stopWorker()],
    ['the service worker stops before the answer arrives', asks(ASSERTION), reached, run => run.stopWorker()],
    ['the extension is removed', asks(), reached, run => run.removeExtension()],
    ['the page loses the bridge', asks(ASSERTION), reached, run => run.stopBridge()],
    ['the program ends while the phone is asked', asks(PENDING), waiting, exits],
    ['the service worker stops while the phone is asked', asks(PENDING), waiting, run => run.stopWorker()],
    ['the extension is removed while the phone is asked', asks(PENDING), waiting, run => run.removeExtension()],
    ['the page loses the bridge while the phone is asked', asks(PENDING), waiting, run => run.stopBridge()],
    ['the program says nothing more', asks(PENDING), waiting, () => {}],
    ['an empty answer', asks(null), reached, () => {}],
    ['an answer without a result', asks({}), reached, () => {}],
    ['an unknown answer', asks({ result: 'later' }), reached, () => {}],
    ['an answer to another question', asks({ result: 'status', paired: true }), reached, () => {}],
    ['half a credential', asks(PENDING, { result: 'credential', credential: { id: 'AQ' } }), reached, () => {}],
    ['a credential that is missing', asks({ result: 'credential' }), reached, () => {}],
    ['the program takes back what it said', asks(PENDING, { result: 'native', reason: 'r' }), reached, () => {}],
  ]) {
    const run = chain(program);
    const call = run.call('get');
    stage(run);
    interrupt(run);
    assert.equal(await settle(run, call), 'NotAllowedError', what);
    assert.deepEqual(run.seen, { prompts: 0, phone: 1 }, what);
  }

  // The same at every point of a call, not only at the ones named above.
  const interruptions = {
    'worker stopped': run => run.stopWorker(),
    'program ended': exits,
    'extension removed': run => run.removeExtension(),
    'bridge lost': run => run.stopBridge(),
    'page busy': run => run.wait(10 * MINUTES),
    'page aborts': (run, controller) => controller.abort(),
  };
  const answers = { approved: [PENDING, ASSERTION], quick: [ASSERTION], silent: [], pending: [PENDING] };
  const outcomes = new Set();
  for (const [name, interrupt] of Object.entries(interruptions)) {
    for (const [answer, replies] of Object.entries(answers)) {
      for (const type of ['create', 'get']) {
        for (let steps = 0, more = true; more; steps++) {
          const run = chain(asks(...replies));
          const controller = new AbortController();
          const call = run.call(type, controller.signal);
          for (let n = 0; n < steps && more; n++) more = run.step();
          interrupt(run, controller);
          const ended = await settle(run, call);
          const what = `${type}, ${answer}, ${name} after ${steps} steps: ${ended}`;
          assert.ok(['browser', 'credential', 'NotAllowedError', 'AbortError'].includes(ended), what);
          assert.equal(run.seen.prompts, ended === 'browser' ? 1 : 0, what);
          assert.ok(!(run.seen.prompts && run.seen.phone), `asked twice: ${what}`);
          outcomes.add(ended);
        }
      }
    }
  }
  assert.equal(outcomes.size, 4, 'every outcome was reached');

  // Whether a phone is paired is a question no person sees. Failing to learn
  // it puts nothing on the screen.
  const page = bridge({ active: false });
  page.say('status', 'a');
  page.ports[0].onDisconnect.fire();
  assert.equal(page.toPage.at(-1).reply.result, 'native');
  assert.equal(page.screen(), '');
})();

Promise.all([pageChecks, handoverChecks]).then(() => console.log('passkey extension: ok'));
