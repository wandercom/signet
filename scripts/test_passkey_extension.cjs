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

// A page nobody has touched cannot ask the phone for a new passkey, even by
// posting the message itself instead of calling through page.js.
{
  const page = bridge({ active: false });
  page.say('create', 'a');
  assert.equal(page.ports.length, 0);
  assert.deepEqual(page.toPage.at(-1).reply, { result: 'native' });
  const touched = bridge({ active: true });
  touched.say('create', 'a');
  assert.equal(touched.ports.length, 1);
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

console.log('passkey extension: ok');
