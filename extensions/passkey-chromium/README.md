# Signet Passkeys (Chromium extension)

Sends a page's passkey calls to the owner's phone, wherever the phone is, or
hands them back to the browser. It is one part of
[remote passkey approval](../../docs/remote-passkey.md) and does nothing without
the `signet-passkey` program paired with a phone.

Status: a tested reference, loaded unpacked. It is not packaged, signed or
published. The phone app it is meant to talk to does not exist yet; tests use a
simulator. **Do not use it to create a passkey for a real account:** the
simulator loses its keys when it exits, and the authenticator identifier sites
would record is provisional. Until both are settled the manifest limits the
extension to `http://localhost`.

## Parts

| File | Where it runs | What it does |
|---|---|---|
| `page.js` | The page's own world, top-level document | Stands in front of `navigator.credentials.create` and `.get`. Returns the phone's result as a standard credential object, or calls the browser's implementation with the page's original arguments. Gives up on an extension that isn't there, and sends a call on only after hearing that it is. |
| `bridge.js` | The extension's isolated world | Refuses to create or use a passkey on the phone for a page nobody has interacted with. Carries each call to the service worker, shows a notice while the phone is being asked and when a call fails, and returns to the page only what it may have. |
| `background.js` | Service worker | Attaches the page's origin as the browser reports it, limits how many calls run at once, and starts the local program over native messaging. |

The script in the page shares a world with the page, so nothing it says is
trusted. Why a call failed, and the phone's name, are shown to the person and
never given to the page. The origin a request is made for comes from the browser, in the service
worker.

Once a call may have been passed on, the browser does not prompt for it. The
browser gets a call only when the local program says it is not for the phone, or
when it is certain that the program never had it. A connection that closes, an
answer that can't be read or one that never comes ends the call with
`NotAllowedError`.

## Permissions

`nativeMessaging`, to start the local program, and content scripts on
`http://localhost`. It reads no page content and makes no network requests of
its own.

## Loading it

1. Open the browser's extensions page, switch on developer mode, choose "Load
   unpacked" and pick this folder. Note the 32-letter id shown.
2. Run `signet-passkey browser install --extension-id <id>`. That is for Chrome.
   For another browser add `--browser` with `chromium`, `chrome-for-testing`,
   `brave` or `edge`, because each one looks in a folder of its own.

`make passkey-e2e` does this in a throwaway profile and checks the whole chain.
`node scripts/test_passkey_extension.cjs` checks the scripts' rules without a
browser, and runs in CI.
