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

// bridge.js in a page. `say` is a message from a script on the page.
function bridge({ active }) {
  const ports = [];
  const toPage = [];
  const shown = [];
  let listener;
  const element = () => {
    const node = { style: {}, children: [], listeners: {}, textContent: '' };
    node.setAttribute = () => {};
    node.attachShadow = () => node;
    node.append = (...items) => node.children.push(...items);
    node.addEventListener = (type, fn) => { node.listeners[type] = fn; };
    node.remove = () => { if (shown.includes(node)) shown.splice(shown.indexOf(node), 1); };
    return node;
  };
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
    document: { createElement: element, body: { append: node => shown.push(node) } },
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
  assert.deepEqual(answer('get', { result: 'something new', reason: 'x' }), { result: 'native' });
  assert.equal(page.screen(), '', 'a call left to the browser says nothing');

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

// The extension stopping while the phone is being asked fails the call. Before
// that, the browser takes it.
for (const asked of [false, true]) {
  const page = bridge({ active: true });
  page.say('get', 'a');
  const port = page.ports.at(-1);
  if (asked) port.onMessage.fire({ result: 'pending', phone: 'P' });
  port.onDisconnect.fire();
  const { reply } = page.toPage.at(-1);
  assert.equal(reply.result, asked ? 'error' : 'native');
  if (asked) {
    assert.equal(reply.name, 'NotAllowedError');
    assert.match(page.screen(), /stopped before your phone answered/);
  }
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

// The local program stopping is no reason to ask again in the browser once the
// phone has the request.
{
  const { hosts, open } = worker();
  const before = open(1);
  hosts[0].onDisconnect.fire();
  assert.equal(before.sent.at(-1).result, 'native');
  const after = open(1);
  hosts[1].onMessage.fire({ result: 'pending', phone: 'P' });
  hosts[1].onDisconnect.fire();
  assert.equal(after.sent.at(-1).result, 'error');
  assert.equal(after.sent.at(-1).name, 'NotAllowedError');
  // The program itself may still hand the call back, when the phone answers
  // that it has no passkey for the site.
  const answered = open(1);
  hosts[2].onMessage.fire({ result: 'pending', phone: 'P' });
  hosts[2].onMessage.fire({ result: 'native', reason: 'r' });
  hosts[2].onDisconnect.fire();
  assert.deepEqual(answered.sent.map(message => message.result), ['pending', 'native']);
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

pageChecks.then(() => console.log('passkey extension: ok'));
