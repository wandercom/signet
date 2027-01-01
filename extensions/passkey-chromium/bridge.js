// Signet Passkeys: bridge between the page and the service worker.
//
// Runs in the extension's isolated world of the top-level document. It
// forwards a passkey call from page.js to the service worker over its own
// connection, shows a notice while the phone is being asked, and returns the
// answer. It adds nothing the page says about itself: the origin is attached
// by the service worker.
//
// This is the last place the page cannot reach. Any script on the page can
// send the messages page.js sends, so a rule that must hold is applied here or
// further in, and everything returned to the page is written by this file: why
// a call failed, and the names of the devices, are for the person.
(() => {
  'use strict';
  if (window.top !== window) return;
  const CHANNEL = 'signet-passkey';
  const KINDS = ['create', 'get', 'status'];
  // The errors a page may receive, each with the text it gets.
  const ERRORS = {
    NotAllowedError: 'The operation either timed out or was not allowed.',
    InvalidStateError: 'The authenticator already holds a passkey for this account.',
    SecurityError: 'The operation is insecure.',
    UnknownError: 'The operation failed.',
  };
  const PROBLEM_MS = 12000;
  // The browser takes the call. Only for one that was not passed on, or that the
  // service worker hands back.
  const unavailable = { result: 'native' };
  const calls = new Map(); // id -> { type, port, request, notice }; no request once it is sent
  let problem = null; // the notice saying why the last call failed

  const toPage = (id, body) =>
    window.postMessage({ channel: CHANNEL, to: 'page', id, ...body }, window.location.origin);

  // The part of a reply the page may have.
  function forPage(reply) {
    if (reply.result === 'credential') return { result: 'credential', credential: reply.credential };
    if (reply.result === 'status') {
      return { result: 'status', available: reply.paired === true && reply.new_passkeys === true };
    }
    if (reply.result === 'error') {
      const name = Object.hasOwn(ERRORS, reply.name) ? reply.name : 'NotAllowedError';
      return { result: 'error', name, message: ERRORS[name] };
    }
    if (reply.result === 'native') return { result: 'native' };
    return { result: 'error', name: 'NotAllowedError', message: ERRORS.NotAllowedError };
  }

  function end(id, reply) {
    const call = calls.get(id);
    if (!call) return;
    calls.delete(id);
    if (call.notice) call.notice.remove();
    try {
      call.port.disconnect();
    } catch {
      // Already closed.
    }
    if (!reply) return;
    // Nobody is waiting for this answer, so a failure is not put on the screen.
    if (call.type === 'status' && reply.result !== 'status') return toPage(id, { reply: unavailable });
    if (reply.result === 'error' && typeof reply.message === 'string') showProblem(reply.message);
    toPage(id, { reply: forPage(reply) });
  }

  // A small notice in the corner, for the person at the computer. Text only,
  // in a closed shadow root.
  function show(message, label, onClick) {
    const host = document.createElement('div');
    host.style.cssText = 'all: initial; position: fixed; top: 16px; right: 16px; z-index: 2147483647;';
    const root = host.attachShadow({ mode: 'closed' });
    const box = document.createElement('div');
    box.setAttribute('role', 'status');
    box.style.cssText =
      'font: 14px/1.4 system-ui, sans-serif; background: #16181d; color: #fff; padding: 12px 14px;' +
      'border-radius: 10px; box-shadow: 0 4px 18px rgba(0,0,0,.35); max-width: 340px;' +
      'display: flex; gap: 12px; align-items: center;';
    const text = document.createElement('span');
    text.textContent = `Signet: ${message}`;
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label;
    button.style.cssText =
      'font: inherit; color: #fff; background: #3a3f4b; border: 0; border-radius: 6px; padding: 6px 10px; cursor: pointer;';
    button.addEventListener('click', onClick);
    box.append(text, button);
    root.append(box);
    (document.body || document.documentElement).append(host);
    return host;
  }

  // Why nothing is happening on this screen.
  function notice(id, phone) {
    const call = calls.get(id);
    if (!call || call.notice) return;
    if (problem) problem.remove();
    call.notice = show(`approve this on ${phone || 'your phone'}.`, 'Cancel', () =>
      end(id, { result: 'error', name: 'NotAllowedError' }));
  }

  // Why the call failed. One at a time, and gone after a while.
  function showProblem(message) {
    if (problem) problem.remove();
    const shown = show(message, 'Dismiss', () => shown.remove());
    problem = shown;
    setTimeout(() => shown.remove(), PROBLEM_MS);
  }

  // page.js is still waiting: pass its call on, once.
  function send(id) {
    const call = calls.get(id);
    if (!call || !call.request) return;
    try {
      call.port.postMessage(call.request);
    } catch {
      return end(id, unavailable); // refused, so not sent
    }
    call.request = null;
  }

  window.addEventListener('message', event => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const data = event.data;
    if (!data || data.channel !== CHANNEL || data.to !== 'bridge' || typeof data.id !== 'string') return;
    if (data.type === 'cancel') return end(data.id, null);
    if (data.type === 'send') return send(data.id);
    if (!KINDS.includes(data.type) || calls.has(data.id)) return;

    // Tell page.js this script is alive. Without this it hands the call to
    // the browser, which is what should happen if the extension was removed
    // or reloaded under an open page. It may have done so already, so the call
    // goes no further until page.js answers.
    toPage(data.id, { received: true });
    // A page nobody has interacted with does not get to reach the phone.
    if (data.type !== 'status' && !(navigator.userActivation && navigator.userActivation.hasBeenActive)) {
      return toPage(data.id, { reply: unavailable });
    }
    let port;
    try {
      port = chrome.runtime.connect({ name: CHANNEL });
    } catch {
      return toPage(data.id, { reply: unavailable });
    }
    calls.set(data.id, {
      type: data.type,
      port,
      request: { type: data.type, options: data.options, mediation: data.mediation },
      notice: null,
    });
    port.onMessage.addListener(message => {
      if (message && message.result === 'pending') return notice(data.id, message.phone);
      end(data.id, message || {});
    });
    port.onDisconnect.addListener(() => {
      const call = calls.get(data.id);
      // Once the call was sent the phone may have it, and the browser must not
      // ask too.
      end(data.id, call && !call.request
        ? { result: 'error', name: 'NotAllowedError', message: 'The extension stopped before your phone answered.' }
        : unavailable);
    });
  });
})();
