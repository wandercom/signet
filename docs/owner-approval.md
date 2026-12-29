# Passkey owner approval app

This revision includes an everyday owner app and a real WebAuthn verifier connected
to the persistent authority core. It is implemented and tested locally; no real
owner key, passkey, vendor account, merchant connection or deployment was provisioned.
Created by Jeremy McEntire as part of Signet's platform-neutral personal authority layer.

## Two preserved implementations

This document primarily describes the tested SQLite exact-approval flow. The later
`owner-native-init` / `owner-native-serve` path connects WebAuthn owner management
to rings and native R2-compatible JSON persistence. It commits credentials and ring
changes atomically; synthetic service-level lifecycle tests pass. Its management
forms and shared HTTP interface still need dedicated browser, concurrency and
independent review. Native purchase requirements currently appear as hashes;
readable binding must be completed before owner-facing use. No existing data was
migrated. See [prototype status](prototype-status.md). Further build is paused.

## See the experience without credentials

From this checkout (Rust 1.89+):

```sh
cargo build --locked -p signet
./target/debug/signet owner-preview --port 4322
```

Open `http://localhost:4322`. This static-only mode has fictional requests, a visible
preview banner and no authentication, authority or purchase endpoints. It shows an
exact $75 lamp exception, adding electronics confirmation, changing a $50 limit to
$80, and backup-passkey management. Preview clicks cannot create real credentials.
The live owner app uses the same assets with real authenticated endpoints instead.

## What the person approves

The SQLite inbox distinguishes external actions, one-time purchases and rule changes.
Purchase review shows the executor-signed merchant, item, quantity, currency, total,
requirements, terms and fulfillment. Rule review shows exact before/after values
and current version. Every action requests fresh passkey user verification; signing
in merely opens the private inbox. Requests expire and never turn an exception into
a standing rule or raise a reorder baseline.

An authenticated agent submits `propose_approval` with an `ApprovedAction` and a
`documents` map from SHA-256 digest to its exact plain UTF-8 text. Missing or
mismatched readable terms are rejected. The agent's labels and text remain claims
from that agent or the trusted quote executor; a hash does not establish that a
merchant is honest or that its fulfillment promise will be met. The trusted
executor must verify those facts. No model-supplied `approved` flag is accepted.

The service creates an immutable proposal, records its client and policy revision,
and exposes its ID through `approval_status` only to that authenticated client.
The owner UI shows the registered agent's operator-configured label and fingerprint.
Approval binds a server-held WebAuthn challenge to that proposal's complete action
and review, owner session, credential epoch, revision and expiry. After verification:

- A rule mutation is signed and committed atomically, once.
- A purchase gets one short-lived exact grant when the agent comes for it. No merchant
  purchase happens here. The separate authenticated executor must reserve and perform it
  under the core's idempotency and reconciliation contract.
- An external approval gives the requesting agent a signed decision for another
  system when it comes for it. Signet issues no grant, changes no rule and performs no
  external action.
- [A pass](authority-service.md#passes) is a signed yes that one agent carries to a machine
  that can't reach Signet. You see who carries it, the one place where it counts, each
  parameter with what you allow for it, how often it works and when it ends.
- A decline ends only the requests that it names, after fresh verification. Nothing
  can approve them any more, and for 30 seconds the owner can undo it.

No verified approval means no. A request that nobody answers expires, and every
control below that takes something away leaves it that way.

### Reviewing an external request

Check the operator's agent label and registered key fingerprint first. The issuer
name (for example, `local-agent`) and readable text are claims made by that agent.
Signet displays the document as plain text, preserving spaces and line breaks.
Expand **Request digest** to compare the full value with the requesting system.
The inbox shows the actual expiry. [You set how long each type waits](#how-long-a-request-waits).
The signed decision still lasts at most two minutes from
[when the agent comes for it](#after-you-approve).
Check the expiry before choosing **Approve with passkey** or **Decline**. Both
choices need a new verified assertion. A passkey check that was already open can't
finish after the request expires, any rule changes or a credential is added or
revoked. The request itself can still wait, so open it and check it again.

The issuer decides what the request digest means. Signet binds the document
hash and the digest separately. It cannot tell whether the description matches
the requested effect. See [external decisions](authority-service.md#external-decisions)
for verification and replay handling.

### How long a request waits

Some questions can wait for days, and some only for minutes. A request waits for a day,
unless the owner chooses otherwise. They can choose ten minutes to 30 days:

- For one type, such as the external requests of one issuer: open a request and choose
  **How long these wait for you**. It counts for every agent.
- For everything without a time of its own: **How long requests wait for you**, in
  **Your rules**. That also lists each type with its own time.

Each change needs a passkey check. It also counts for the requests that wait now, from
when each one arrived, so a shorter time can end some at once.

An agent can ask for less with `--valid-for SECONDS`, when the answer is of no use after
that. It can never get more than the owner allows. A purchase also ends when its price
does: the shop's side signs how long a quote holds, up to 30 days. A request that ends
without an answer is never an approval.

A change to a rule leaves the other questions waiting. Only requests about that same rule
end with it, because they show the rule as it was, and so do requests to revoke a grant,
because the change already ends every unspent grant. Adding a passkey leaves them too.
Removing one ends every request that waits, in case someone else used it.

### When a changed rule starts to allow more

A rule lets an agent buy without asking you, so a mistake in one, or a yes given in a
hurry, could cost more than one purchase. After you approve a change of a rule:

- **What it takes away** counts at once: a lower limit, a rule to always ask first, or the
  removal of a rule that allowed something.
- **What it adds** starts two days later: a higher limit, a new rule that allows something,
  or the removal of one that kept something back.

Until then, a purchase that only the change allows comes to you as a request, so your
agent never waits two days for something that you want today. **Your rules** shows each
change that waits, when it starts and the rule as it was before. **Put it back** undoes the
change with a passkey check and counts at once.

Signet doesn't judge which changes allow more. Until a change starts, the rule as it was
keeps counting beside the rule as it is. A purchase has to fit both, and it is the same rule
that has to allow it in both. So a new rule can't take the place of one that you removed the
day before. If you change a rule again before the first change starts, each earlier version
counts for its own time, also one that only took something away. **Put it back** returns to
the earliest of them. If the rule changed again since you opened the page, it asks you to
look once more first.

**When a changed rule may allow more**, in **Your rules**, sets the time, from none to 30
days. A longer time counts at once. A shorter one starts only after the time that counts
now, because otherwise it would be a way around it.

The wait is for rules only. A purchase or an external request that you approve is one exact
thing, and doesn't wait.

### After you approve

The previous section says when a rule change counts. A purchase or an external approval is there for the agent
to collect, because it may be busy or away when you answer. Nothing is signed until the
agent asks for the answer. Then it has at most two minutes to use it, and asking again
gives the same answer and no more time. The agent has to come before the time at which
the request would have ended.

**Approved, not collected yet**, under the list, shows what still waits for its agent.
**Take back** needs no passkey, because it only makes the request an open question again.
Once the agent has collected the answer, it can't be taken back.

A pass is the exception: it lasts until its own end, not for two minutes, and you can take
it back after the agent collected it. **Passes that agents carry**, under the list, shows
the ones that still count, and **Take back** needs no passkey. The place that checks a pass
refuses it once it reads the new list of withdrawn passes, so how old it lets that list get
is how long a pass can outlive your no. Blocking an agent takes back every pass that it asked
for or carries. Removing a passkey doesn't, so take back any pass that you doubt.

What else ends an answer that wasn't collected:

- **A block** of the agent ends all of its answers, for good.
- **Removing a passkey** ends every answer, in case someone else used it.
- **A change to a rule, or a new passkey,** ends one to a purchase, as it ends every grant
  that wasn't spent. One to an external
  request or a pass stays, because no rule has a part in it.

### When there are too many requests

**Find or group**, above the list, gets to the ones that matter while the rest wait:

- **Words** finds the requests that hold all of them, anywhere in the full text, the
  issuer, the shop, the agent's name or its key. Upper and lower case are the same.
- **Those that expire soonest** puts the most urgent first, with or without words.
- **By type and sender** counts each agent's requests by what they are about: the issuer
  of an external request, or its kind for the others. Each group can be shown alone or
  declined whole with one passkey check. Agents take turns here, so one that makes up
  many issuers can't push another agent's groups out.

**See what it asks**, in the **Agents** view, shows one agent's requests. The list stays
narrowed after a refresh or an answer until **Show everything**. Every search goes through
all that waits, not only what the page has loaded. The type and the text are what the agent
wrote. Only the key is verified.

One passkey check can decline many requests: pick them in the list, or choose
**Decline all**. That covers the requests that the page had counted, never one that
arrived later. Requests hidden by a mute are left out and stay hidden. If a request
came back to the list since the page loaded, because of an undo or because a mute
ended, nothing is declined and the page loads the new list.

For 30 seconds after any decline, **Undo** puts the requests back in the list. It
needs no passkey, because it only makes them wait again until the time at which
they would have expired anyway. Until those 30 seconds are over, the agent sees
the request as still pending, so an undo never takes back an answer that it has. The
declined requests keep counting toward the agent's limit for those 30 seconds.

An agent that repeats a request gets the one it already has: the one that still waits,
or the same no for an hour after a decline. Neither puts anything new in the list, and
neither makes a wait or a no last longer. Signet compares what the request would do,
never how the agent describes it: the issuer and digest of an external request, the
exact purchase, or the exact rule change. The owner keeps reading the text that came
first. If any of that differs, it is a new request. While an approval is there to collect,
a repeat gets that one. After it is collected, or after a wait that ended, the same request
can be made again.

**Declined earlier**, in the **Agents** view, lists each remembered no with its end.
A passkey lets the agent ask one of them again, or all of them. That approves nothing.
An agent can still avoid the memory by changing the request a little each time. A
rule for the whole type, the limit on waiting requests, a mute and a block are there for
that.

**Decline this every time**, under an open request, makes a rule of the no. From then on
the agent is told `the owner declines this request every time` and the owner isn't asked:

- **Only exactly this** covers the same request until anything it would do changes, such
  as the price, the item or the digest. Then the owner is asked again. As above, new
  words alone don't count.
- **Every one of its type** covers the same agent and the same issuer, or the same
  kind for a request that isn't external.

The owner chooses its end: a day, a week, 30 days or until they remove it. The rule also
declines what already waits and fits. **Undo** puts that back and removes the rule with it.
It outlasts changes to other rules. It only stops the asking: what a standing rule allows
is still allowed. Making and removing one each need a passkey. **Your rules** lists them,
with how often each was used and when last. What they decline is counted there and
otherwise not kept, so a flood of it fills nothing.

The **Agents** view shows each registered agent with what it has waiting:

| Control | What it does | Needs a passkey |
| --- | --- | --- |
| **Stop new requests** | Refuses every new request, from every agent. What already waits stays. Standing rules keep working. | No |
| **Accept requests again** | Ends the stop. | Yes |
| **Mute** | Hides one agent's requests from the list for an hour or a day, and closes one that is open. They still count for that agent, and expire as usual. | No |
| **Show again** | Ends the mute early. | Yes |
| **Block** | Refuses every message from one agent, also where a standing rule would allow the action. Declines what it has waiting, without an undo, and takes away what you approved and it didn't collect. A purchase grant that it already has can't be reserved. | No |
| **Let it ask again**, **Forget them all** | Forgets a remembered no, so the same request can come back. | Yes |
| **Decline this every time** | Says no to the same request, or to every one of its type from that agent, without asking the owner. | Yes |
| **Ask me again** | Removes such a rule. What was declined stays declined. | Yes |
| **Take back** | Takes away an approval that the agent didn't collect yet. The request waits again. | No |
| **Unblock** | Lets the agent ask again. What was declined stays declined. | Yes |

Controls that only take something away act at once in a signed-in session, so they
work while a flood is under way. Controls that give something back need a verified
passkey. All of them are kept in the audit record and survive a restart.

An agent here is the holder of one registered key. Two programs that share a key are
one agent, and blocking it blocks both. A block doesn't recall a signed external
approval that the agent already collected. That one ends at its own expiry, at most
two minutes after it was signed. Work that the executor already reserved can still
be completed and reconciled.

Native rings have no request inbox yet, so these controls exist only in the
SQLite service.

## Authentication and isolated signing

[`webauthn-rs` 0.5.5](https://docs.rs/webauthn-rs/0.5.5/webauthn_rs/) handles registration
and assertion cryptography, RP-ID binding, exact origin, challenge, signature and
required user verification. Signet additionally checks session/CSRF, short expiry,
one-shot ceremony IDs, current credential revocation, counters, proposal binding
and policy revisions in the transaction that changes authority. The dependency is
pinned; no custom WebAuthn cryptography or fake production authenticator is used.

WebAuthn assertions are **not** arbitrary Ed25519 signatures. The server verifies
the passkey assertion, then its injected owner signer signs the exact core approval.
Neither browser nor agent receives the signer key or a generic signing endpoint.
The authenticator verifies the relying party and user; the trusted Signet page
presents the transaction. This is not a claim that an authenticator displays or
independently understands the purchase itself. Synced passkeys may have zero
signature counters; challenge one-use and database state still prevent replay.

The software-file signer requires an externally provisioned 32-byte binary seed,
mode 0600, a mode-0700 parent, and no symbolic/hard links. Buffers are zeroized.
It pins the public key to the authority configuration. This is software custody,
not a hardware-key claim. Deploy the process, executable, signer, configuration and
SQLite/WAL files under an account or boundary the agent cannot read or modify.
Same-user macOS file permissions are **not** process isolation. An injected `Signer`
backend permits later reviewed hardware/remote custody without exposing key material.

## Enrollment, backup and recovery

An operator privately delivers a high-entropy one-time invitation. Only its SHA-256
hash is stored in `OwnerConfig`; it expires within 15 minutes of first setup. The
first registration needs that invitation and WebAuthn user verification. The
initialized flag is durable, so removing every credential cannot reopen bootstrap.

After first enrollment the SQLite page warns that losing access to your only
passkey will lock you out permanently. Choose **Add a backup passkey** to open
the Passkeys tab. Use a different device or a separate security key.

Add a backup by first verifying an existing passkey, then completing a separate,
bound registration ceremony. Up to eight active passkeys are supported. Revoking
a key requires a different enrolled passkey; the last key cannot be removed.
In the SQLite implementation, adding or revoking a key advances the credential
epoch and policy revision, invalidating other sessions, ceremonies and unspent
grants. Revoking one also ends every request that waits. Already reserved merchant work cannot be undone by revoking a key.

**Native prototype limitation:** passkey revocation advances the owner credential
epoch, but does not invalidate existing ring delegations. Those assignments can
still reserve new actions until separately revoked or expired. Do not treat a
native passkey revocation as revoking all authority it previously approved. This
is a blocker for live use and must be repaired with cross-instance forcing tests
before a native owner service is deployed.

Use a separately enrolled backup if a passkey is lost. If every key is lost,
approvals stay locked. There is no email reset, agent override or automatic ledger
restore. A reviewed operator recovery into a new authority plus reconciliation of
outstanding work remains an operational gate. Agent/executor key rotation and
owner-signing-key rotation are not exposed by this app. Do not reset the database
to recover access: doing so can resurrect old authority or lose execution records.

## Bootstrap a new SQLite owner

For local development, choose a new directory under a private parent and run
this from a terminal whose output is private. Use the same localhost port for
the service, browser and agent.

```sh
signet owner-bootstrap --dir ./service --rp-id localhost \
  --origin http://localhost:4322 --display-name 'Test owner' --agent-label 'Local agent'
signet owner-serve --database ./service/authority.sqlite \
  --trust-config ./service/trust.json --owner-config ./service/owner.json \
  --owner-key-file ./service/owner.seed --port 4322
```

Bootstrap refuses an existing directory. It creates a 0700 directory with
0600 files `owner.seed`, `executor.seed`, `agent.seed`, `trust.json`, `owner.json`
and `authority.sqlite`. It initializes and pins both configurations. The single
JSON response contains the one-time `invitation` and Unix `expires_at`, 15
minutes after creation. Deliver the invitation privately and enter it on the
trusted enrollment page. Only its hash is stored. Do not log the output.
Bootstrap checks the origin, relying-party ID and labels before it creates
anything, so a rejected configuration, such as an origin that is not an exact
HTTPS origin, leaves no files and you can retry at the same path. If a later
step fails, bootstrap removes the directory it created. A bootstrap interrupted by a crash
or signal can still leave a partial directory. Inspect it before starting
again in a fresh directory.

For real use the directory belongs under a separate service account. Provision
the agent and executor seeds privately to their respective accounts and keep
the owner seed, owner configuration and database inaccessible to them. The
agent needs only its own protected seed and an independently trusted copy of
`trust.json`. Protect that copy from modification. The development layout
places all three seeds together for initial provisioning and provides no
same-user isolation.

### Give each agent its own key

Register every agent that you want to see, limit, mute or block on its own. Agents that
share a key also share one place in the queue. Run this as the operator of the service:

```sh
signet owner-add-agent --database ./service/authority.sqlite \
  --trust-config ./service/trust.json --owner-config ./service/owner.json \
  --agent-label 'Second agent' --agent-key-file ./second-agent/agent.seed
```

It creates the key if the file isn't there. The key's directory must already exist with
mode 0700. It adds the agent to the database, `trust.json` and `owner.json`, and prints
the agent's `client_key`. Nothing that waits, no rule and no passkey changes. The queue is
shared out [among the registered agents](authority-service.md), so each gets a little less.
Restart `owner-serve` afterwards: a running service refuses the new agent until then.
Then give the agent its key and every agent the new `trust.json`.

Whoever checks approvals has a copy of `trust.json` too. Once that copy names two agents,
`external-verify` refuses to guess which one asked, so give it the new copy and its
`--client-key` in the same change.

A refused command registers nothing. A key that it made stays, and the next run uses it. If
it is interrupted, or says that the agent is registered but a file is not up to date, run
the same command again to finish it, and only then restart the service: it refuses files
that don't fit the database. After you restore an older copy of the
database, the command refuses files that name an agent the copy doesn't have, the one you
are adding included. Put back the files of the same copy first. An agent can't be removed. Block it in the app instead.

## Manual operator configuration

After choosing and protecting the service boundary, an operator supplies the
existing authority database/trust configuration and an `OwnerConfig` JSON file:

```json
{
  "rp_id": "owner.example.com",
  "origin": "https://owner.example.com",
  "user_id": "<stable operator-generated UUID>",
  "display_name": "Your name",
  "agent_labels": {"<provisioned agent public key>": "My personal agent"},
  "enrollment_token_hash": "<SHA-256 of privately delivered random invitation>",
  "enrollment_expires_at": 0
}
```

Placeholders are deliberately unusable. Supply a future Unix expiry within 15
minutes when initializing owner metadata; the pinned config must stay identical
on restarts, including the original expiry. Existing enrollments continue after
that invitation expires. The RP and exact origin are pinned in the database.
HTTPS is required except an explicit `http://localhost:PORT` origin with RP
`localhost` for development. Never broaden an origin to make a failing test pass.

```sh
signet owner-serve \
  --database /private/service/authority.sqlite \
  --trust-config /private/service/trust.json \
  --owner-config /private/service/owner.json \
  --owner-key-file /private/signer/owner.seed \
  --port 4322
```

The CLI binds **127.0.0.1 only**. Production HTTPS termination, exact Host forwarding,
trusted service placement, rate limiting, monitoring and rollback-safe backups need
separate review. Do not expose it publicly by forwarding a port as an integration
shortcut. Configuration currently supports one owner per authority, not multitenancy.
Passkey records and readable review terms are stored in the protected authority
SQLite database, not encrypted by the separate vault runtime.

## HTTP and MCP adapters

- `/api/session` issues an opaque HttpOnly, SameSite=Strict cookie and CSRF token.
  HTTPS uses a Secure `__Host-` cookie. Enrollment/login rotate session IDs.
- Browser POSTs require exact Origin, Host, cookie and CSRF. Cross-site requests
  fail closed. CSP prevents framing and third-party scripts; responses are no-store.
- `/api/agent` accepts the same authenticated signed envelope as the stdio core.
- `GET /api/withdrawn-passes` gives anyone the signed list of the passes that the owner
  took back. It holds random IDs and nothing about them. The Host must match.
- `/mcp` supports stateless Streamable HTTP JSON responses: POST initialize, ping,
  tools/list and tools/call; accepted notifications return 202, GET returns 405.
  Accept must include JSON and event-stream, supported protocol headers are
  validated, and invalid supplied origins return 403. There is no SSE push stream.

The agent adapter owns its provisioned agent signature; browser owner cookies do
not authorize agent calls. Signed client authentication is implemented, but vendor
OAuth/discovery, remote session binding, host validation and public deployment are
**not** supplied. Host approval policies still apply. Only Signet-routed actions
are governed; this cannot veto unrelated platform tools.

## Verification and remaining gates

Run `make check`. Owner tests use `webauthn-authenticator-rs` software passkeys with
synthetic user-verification flags and ephemeral random keys, never a real device
or ambient vault. They cover UV, RP/origin/port rejection, challenge expiry,
session/action/revision binding, replay and counter regression, concurrent proposal
completion, grant invalidation, enrollment/backup/revocation, restart behavior,
signer failure rollback, HTTP cookies/CSRF and MCP boundary behavior.

The external CLI test uses a temporary loopback service and a software passkey.
Run `node scripts/test_external_review.cjs` separately for the HTML escaping
check, and `node scripts/test_inbox_viewport.cjs` with Chrome installed (set
`CHROME` if it isn't on the path as `google-chrome`) to check that a request
selected far down a long inbox comes into view at desktop and phone sizes. That
test uses made-up requests. No real device, passkey or deployment was used for
the external flow.

Earlier Chrome desktop/mobile review covers the fictional UI, keyboard interaction, overflow,
accessible names and browser errors. Real-device passkey interoperability, an
independent security review, deployment isolation, reviewed recovery/key rotation,
merchant execution/reconciliation, vendor access and per-host testing remain before
live use. Local tests do not certify production custody.
