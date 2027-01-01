// Signet Passkeys: the page side.
//
// Runs in the page's own world, before any page script, in the top-level
// document only. It stands in front of navigator.credentials.create and .get.
// For each call it asks the extension whether the phone handles it. If so it
// returns what the phone signed, shaped like the object the browser would
// return. If not, it calls the browser's own implementation with the page's
// original arguments, exactly as if this script were not here.
//
// A person must not be asked twice for one call. So a call is the browser's
// only when the extension says so, or was never told to pass it on. Once it was
// told, anything else that happens ends the call.
//
// This script decides nothing about trust. It shares a world with the page,
// so anything it says could be said by the page. The origin a request is made
// for is taken from the browser by the service worker, and the phone shows it
// to the owner.
(() => {
  'use strict';
  if (window.top !== window) return;
  if (typeof CredentialsContainer !== 'function' || typeof PublicKeyCredential !== 'function') return;

  const CHANNEL = 'signet-passkey';
  // How long the bridge has to say it is there before a call is left to the
  // browser.
  const BRIDGE_MS = 1500;
  // How long a call that was passed on may take. The local program gives up
  // before this, so it only ends a call whose answer was lost.
  const ANSWER_MS = 180000;
  // How long an answer about whether a phone is paired is reused.
  const STATUS_MS = 10000;
  const browser = {
    create: CredentialsContainer.prototype.create,
    get: CredentialsContainer.prototype.get,
    platformAvailable: PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable,
  };
  const waiting = new Map(); // id -> { settle, passOn, timer }
  let serial = 0;

  window.addEventListener('message', event => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data.channel !== CHANNEL || data.to !== 'page') return;
    const call = waiting.get(data.id);
    if (!call) return;
    if (data.received) return call.passOn();
    waiting.delete(data.id);
    clearTimeout(call.timer);
    call.settle(data.reply);
  });

  // Ask the extension. The bridge says it is there, and only then is it told to
  // pass the call on: a call this script has given up on goes no further.
  // Resolves with the extension's reply. A missing extension counts as "leave it
  // to the browser", and an answer that never comes as a failed call.
  function ask(type, body, signal) {
    return new Promise((resolve, reject) => {
      const id = `${Date.now()}-${++serial}-${Math.random().toString(36).slice(2)}`;
      const post = message =>
        window.postMessage({ channel: CHANNEL, to: 'bridge', id, ...message }, window.location.origin);
      const giveUp = reply => {
        if (!waiting.delete(id)) return;
        post({ type: 'cancel' });
        settle(reply);
      };
      const call = { timer: setTimeout(() => giveUp({ result: 'native' }), BRIDGE_MS) };
      call.passOn = () => {
        call.passOn = () => {};
        clearTimeout(call.timer);
        call.timer = setTimeout(() => giveUp({ result: 'error' }), ANSWER_MS);
        post({ type: 'send' });
      };
      let abort;
      // However the call ends, it stops listening to the page's signal.
      const settle = call.settle = reply => {
        if (abort) signal.removeEventListener('abort', abort);
        resolve(reply);
      };
      waiting.set(id, call);
      if (signal) {
        abort = () => {
          if (!waiting.delete(id)) return;
          clearTimeout(call.timer);
          post({ type: 'cancel' });
          reject(signal.reason !== undefined
            ? signal.reason
            : new DOMException('The operation was aborted.', 'AbortError'));
        };
        if (signal.aborted) return abort();
        signal.addEventListener('abort', abort, { once: true });
      }
      post({ type, ...body });
    });
  }

  function bytesOf(source) {
    if (ArrayBuffer.isView(source)) {
      return new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
    }
    if (Object.prototype.toString.call(source) === '[object ArrayBuffer]') {
      return new Uint8Array(source);
    }
    throw new TypeError('not a buffer');
  }

  function encode(source) {
    let raw = '';
    for (const byte of bytesOf(source)) raw += String.fromCharCode(byte);
    return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function decode(text) {
    const padded = text.replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4));
    return Uint8Array.from(raw, c => c.charCodeAt(0)).buffer;
  }

  const descriptors = list =>
    Array.from(list || [], item => ({ type: item.type, id: encode(item.id), transports: item.transports }));

  // The standard JSON form of the page's options. Throws on anything
  // unexpected, and the caller then leaves the call to the browser, which
  // reports the error the page should see.
  function creationJSON(options) {
    const selection = options.authenticatorSelection;
    return {
      rp: { id: options.rp.id, name: options.rp.name },
      user: {
        id: encode(options.user.id),
        name: options.user.name,
        displayName: options.user.displayName,
      },
      challenge: encode(options.challenge),
      pubKeyCredParams: Array.from(options.pubKeyCredParams, p => ({ type: p.type, alg: p.alg })),
      timeout: options.timeout,
      excludeCredentials: descriptors(options.excludeCredentials),
      authenticatorSelection: selection && {
        authenticatorAttachment: selection.authenticatorAttachment,
        residentKey: selection.residentKey,
        requireResidentKey: selection.requireResidentKey,
        userVerification: selection.userVerification,
      },
      attestation: options.attestation,
      extensions: options.extensions && options.extensions.credProps ? { credProps: true } : undefined,
    };
  }

  // Extensions a site can insist on. The phone has neither, so the browser
  // decides what becomes of the call. Others are optional, and a site is
  // prepared for an answer without them.
  const insistsOnExtension = ({ extensions }) => Boolean(extensions) && (
    (extensions.largeBlob && extensions.largeBlob.support === 'required') ||
    extensions.enforceCredentialProtectionPolicy === true);

  // Whether the call asks for a passkey and nothing else, in the ordinary way.
  // The phone can't offer passwords or other sign-ins next to a passkey, or
  // answer at once, as the sign-in through the browser's autofill list and the
  // immediate kind need.
  const isPlainPasskeyCall = options => Boolean(options.publicKey) &&
    [undefined, 'optional', 'required'].includes(options.mediation) &&
    [undefined, 'active'].includes(options.uiMode) &&
    !['password', 'federated', 'identity', 'otp', 'digital'].some(kind => options[kind]);

  function requestJSON(options) {
    return {
      challenge: encode(options.challenge),
      timeout: options.timeout,
      rpId: options.rpId,
      allowCredentials: descriptors(options.allowCredentials),
      userVerification: options.userVerification,
    };
  }

  // An object that looks like the browser's own result by the means pages use:
  // instanceof, the standard properties, and the standard methods. It is not a
  // browser object, and a script can't make one. The properties are the
  // object's own, so reading them works, but taking a getter from the browser's
  // prototype and applying it to this object throws, and so does
  // structuredClone.
  function credentialFrom(json, created) {
    const fields = json.response;
    const response = created
      ? {
          clientDataJSON: decode(fields.clientDataJSON),
          attestationObject: decode(fields.attestationObject),
          getAuthenticatorData: () => decode(fields.authenticatorData),
          getPublicKey: () => (fields.publicKey ? decode(fields.publicKey) : null),
          getPublicKeyAlgorithm: () => fields.publicKeyAlgorithm,
          getTransports: () => Array.from(fields.transports || []),
        }
      : {
          clientDataJSON: decode(fields.clientDataJSON),
          authenticatorData: decode(fields.authenticatorData),
          signature: decode(fields.signature),
          userHandle: fields.userHandle ? decode(fields.userHandle) : null,
        };
    Object.setPrototypeOf(
      response,
      (created ? AuthenticatorAttestationResponse : AuthenticatorAssertionResponse).prototype
    );
    const credential = {
      id: json.id,
      rawId: decode(json.rawId),
      type: 'public-key',
      authenticatorAttachment: json.authenticatorAttachment || null,
      response,
      getClientExtensionResults: () => structuredClone(json.clientExtensionResults || {}),
      toJSON: () => structuredClone(json),
    };
    Object.setPrototypeOf(credential, PublicKeyCredential.prototype);
    return credential;
  }

  async function handle(type, container, args) {
    const fallback = () => browser[type].apply(container, args);
    // A page nobody has interacted with does not get to reach the phone. Leave
    // it to the browser at once. bridge.js is what enforces this.
    if (!(navigator.userActivation && navigator.userActivation.hasBeenActive)) {
      return fallback();
    }
    const options = args[0];
    if (!options || !isPlainPasskeyCall(options)) return fallback();
    const { publicKey } = options;
    let json;
    try {
      if (type === 'create' && insistsOnExtension(publicKey)) return fallback();
      json = type === 'create' ? creationJSON(publicKey) : requestJSON(publicKey);
    } catch {
      return fallback();
    }
    const reply = await ask(type, { options: json, mediation: options.mediation }, options.signal);
    if (reply && reply.result === 'native') return fallback();
    if (reply && reply.result === 'credential') {
      try {
        return credentialFrom(reply.credential, type === 'create');
      } catch {
        throw new DOMException('The answer from the phone could not be used.', 'NotAllowedError');
      }
    }
    const { name, message } = (reply && reply.result === 'error' && reply) || {};
    throw new DOMException(message || 'The request was not completed.', name || 'NotAllowedError');
  }

  // Defined as methods so `this` is checked the way the originals check it.
  const wrapped = {
    create(...args) {
      if (!(this instanceof CredentialsContainer)) return browser.create.apply(this, args);
      return handle('create', this, args);
    },
    get(...args) {
      if (!(this instanceof CredentialsContainer)) return browser.get.apply(this, args);
      return handle('get', this, args);
    },
  };
  CredentialsContainer.prototype.create = wrapped.create;
  CredentialsContainer.prototype.get = wrapped.get;

  // Sites often hide their passkey option unless the device reports a built-in
  // authenticator. A computer paired with a phone has one, in effect.
  if (typeof browser.platformAvailable === 'function') {
    let status;
    let asked;
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = function () {
      // The owner may pair or unpair while the page is open.
      if (!status || Math.abs(Date.now() - asked) >= STATUS_MS) {
        asked = Date.now();
        status = ask('status', {}).catch(() => null);
      }
      return status.then(reply =>
        reply && reply.result === 'status' && reply.available === true
          ? true
          : browser.platformAvailable.call(PublicKeyCredential)
      );
    };
  }
})();
