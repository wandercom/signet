# Authenticated authority core

This source revision implements durable personal-authority state, distinct from
the fictional website preview and the legacy vault/MCP dispatcher. It is a real
local component with signed caller authentication, owner approvals, SQLite
transactions, rule revisions, grants, execution reservations and receipt-backed
baselines. **It is not yet a deployed consumer approval app or merchant service.**

Code: [`authority`](../crates/signet/src/authority/mod.rs),
[wire types](../crates/signet/src/authority/types.rs),
[MCP relay](../crates/signet/src/authority/mcp.rs),
[adversarial/process tests](../crates/signet/tests/authority_contract.rs).

## Start with the executable contract

```sh
make check
cargo run --locked -p signet --example authority_walkthrough
```

The walkthrough creates random **synthetic** owner, agent and executor keys in
memory and a private temporary database. It adds a $50 rule, requests an exact
$75 exception, reserves that purchase once, rejects replay, and verifies the
standing limit stayed $50. It performs no network requests or purchases. Its
automatic test signatures are not a human-authentication mechanism; do not use
this signer pattern in a real agent deployment.

## Trust and roles

| Role | Authority | Must not be controlled by the model |
|---|---|---|
| Owner signer | Signs the exact approval envelope after authenticating the person and displaying its complete action | Private key, confirmation surface, account enrollment/recovery |
| Agent adapter | Signs requests using one provisioned agent identity; can propose purchases, submit owner signatures and commit approved mutations | It cannot enroll keys, manufacture owner signatures or record purchase completion |
| Executor | Attests the exact quote, consumes purchase grants and records authenticated provider outcomes | Private executor key, merchant credentials, quote verification, idempotent provider calls |
| Authority service | Pins these public keys and mediates all state changes in one database | Process, executable, configuration, database/WAL files, clock and backups |

An OAuth connection, host confirmation, `approved: true`, model-generated text or
access to the same macOS login is not owner authentication. The owner and executor
keys must differ from every agent key. The service rejects unknown/weak keys and
pins its complete trust configuration in the database. Agent/executor enrollment, signing-key rotation and recovery are operator work.
The separate owner app exposes passkey enrollment and revocation, with no generic signing operation.

The [passkey owner approval app](owner-approval.md) now authenticates the person
with `webauthn-rs`, displays the exact purchase, rule change or external request, and invokes the
isolated owner signer only after a fresh verified assertion. It supports one-time
bootstrap, authenticated backup enrollment and revocation. WebAuthn does not itself
produce arbitrary Ed25519 signatures; the app bridges that verified assertion to
the pinned signer. The legacy passkey abstraction is not used for this boundary.

## Deployment decisions still required

The chosen implementation is a passkey-backed web approval app with an injected
signer. It is implemented and tested locally with synthetic authenticators. Select
an isolated service account/sandbox or trusted service host before live use.
Hardware custody, all-keys-lost recovery/key rotation, real-device validation and
merchant integrations remain gates. No real credentials, hosting, account grants,
remote access, merchant registration or transactions were provisioned.

## Operator bootstrap and adapters

For a new SQLite service, [owner-bootstrap](owner-approval.md#bootstrap-a-new-sqlite-owner)
generates the keys and pinned files. An operator can also provision keys
separately and supply a JSON trust configuration.

```json
{
  "authority_id": "operator-assigned-unique-authority-id",
  "owner_key": "<64 lowercase hex characters: owner public key>",
  "agent_keys": ["<64 lowercase hex characters: agent public key>"],
  "executor_key": "<64 lowercase hex characters: executor public key>"
}
```

These placeholders deliberately are not usable credentials. Keep the private
keys with their separate trusted signers. In an isolated service environment:

```sh
signet authority-init --database /private/service/authority.sqlite --trust-config /private/service/trust.json
signet authority-serve --database /private/service/authority.sqlite --trust-config /private/service/trust.json
# Or wrap the same authenticated contract in standard stdio MCP:
signet authority-serve --mcp --database /private/service/authority.sqlite --trust-config /private/service/trust.json
```

The parent directory must already be private (Unix mode 0700). Bootstrap creates
a new mode-0600 file and refuses to overwrite it. Serving opens existing state
and refuses changed trust configuration. Do not give an unrestricted agent file
access to this directory or launch this as a same-user "security sandbox".
File modes protect other accounts; they do not isolate processes with the same UID.
This implementation fails closed on platforms without its Unix permission backend.

Raw mode accepts one `SignedMessage` JSON object per line and returns
`{"ok":true,"result":...}` or `{"ok":false,"error":...}`. Input is bounded to
64 KiB per line. Diagnostics use stderr. No legacy vault config or private key is
loaded. MCP mode supports initialize, ping, tools/list and tools/call with one
`authority_request` tool whose arguments are the same signed envelope. The tool
is explicitly marked write-capable; a host may impose additional confirmations.
Notifications cannot execute authority operations.
These two modes hold no owner signer, so they never collect what the owner approved:
`approval_status` says `"collected":false` until the agent asks the owner service.

The owner service adds signed HTTP and stateless Streamable HTTP MCP adapters;
see [HTTP contract](owner-approval.md#http-and-mcp-adapters). HTTPS deployment,
vendor OAuth/session binding and host-specific review remain integration work. A relay must bind its provisioned agent
identity to the authenticated host session and prevent cross-session signing.
Never expose the owner or executor signer to an LLM as a general tool. Authenticate
the service channel and responses; raw stdio assumes a trusted local endpoint.

## Signed wire format

```json
{"payload":"<base64url, no padding, of original UTF-8 JSON>","signature":"<128 hex characters>"}
```

Ed25519 signing input is **UTF-8 domain + a single NUL byte + the original decoded
payload bytes**. Verification does not reserialize JSON. Use the exported
`signing_bytes` function or implement these bytes exactly. There is no ambiguous
cross-language JSON canonicalization step. Unknown fields, wrong types, malformed
signatures, missing identities, future timestamps and excessive lifetimes fail.

| Domain | Payload type | Signed by |
|---|---|---|
| `signet.authority-request.v1` | `Request` | Registered agent or executor |
| `signet.owner-approval.v1` | `OwnerApproval` | Pinned owner signer |
| `signet.executor-quote.v1` | `Quote` | Pinned executor |

Every payload binds `authority_id`, `client_key`, `issued_at` and `expires_at`.
Requests and approvals have a fresh 256-bit lowercase-hex `nonce`; quotes have a
stable 256-bit `quote_id`. Lifetimes are positive and at most 300 seconds, except for a
quote. That says how long its price holds, so it can last 30 days while the owner decides.
A grant for it still lasts at most 300 seconds.
Use service-clock seconds since Unix epoch. Owner approvals additionally bind
the current `policy_revision` and the exact action. Read the Rust wire types for
all required fields; do not infer fields from prose or natural-language requests.

An authenticated agent snapshot request, before signing, looks like:

```json
{
  "authority_id": "<provisioned authority>",
  "client_key": "<provisioned agent public key>",
  "nonce": "<fresh 256-bit hex nonce>",
  "issued_at": 0,
  "expires_at": 120,
  "command": {"method": "snapshot"}
}
```

The example timestamps are intentionally expired; supply current service time.
Successful request nonces are persisted. For a lost response, use a new signed
snapshot request to inspect committed state; never turn a timeout into a fresh
purchase intent. Failed transactions roll back their nonce and all effects.

## External decisions

The SQLite `propose_approval` command accepts a third action kind. The example
uses placeholders for lowercase hex digests. The macOS installer defaults to
`--agent-label "Local agent"` and `--issuer local-agent`. If you set `--issuer NAME`,
use that name throughout the examples below.

```json
{
  "method": "propose_approval",
  "valid_for": 3600,
  "action": {
    "kind": "external",
    "issuer": "local-agent",
    "request_digest": "<64 hex characters>",
    "document": "<64 hex characters>"
  },
  "documents": {"<same document digest>": "Approve this exact external request."}
}
```

An issuer has 1–64 ASCII lowercase letters, digits or hyphens. It is an
agent-supplied claim. The macOS installer also refuses an issuer that starts
with a hyphen, because it passes the value as a separate argument; on the
command line use `--issuer=-name` for such an issuer. The issuer defines the request digest. The document
digest is SHA-256 of the supplied UTF-8 bytes, including any final newline.
The referenced document must contain 1–8192 bytes. LF is the only allowed
control character. Existing readable-term checks also reject whitespace-only
text and bidirectional embedding, override and isolate controls. Other terms
retain their 4096-byte limit and single-line requirement.

The optional `valid_for` field on the signed proposal command asks for the inbox
wait, in seconds from acceptance by the service. The range is 60–2592000 inclusive.
The owner sets the longest wait [for each type](owner-approval.md#how-long-a-request-waits),
a day unless they change it. A proposal gets the shorter of the two, and a purchase no
longer than its quote. The reply's `expires_at` says when it ends. The owner can change
that later, so read it again from `approval_status`. Each
client has two queues at the current policy revision, one for external proposals
and one for purchases and rule changes, so a full external queue never blocks the
other kinds. [How many can wait](#how-many-requests-can-wait) says how long a queue
can get. The owner
inbox counts every waiting request and lists short summaries 128 at a time;
**Show more** loads the next ones. The first page takes turns between queues,
so it always has the newest request in each agent's external queue and in its
other queue, whatever other agents file. The pages after it go through every
request that was waiting when the inbox was opened, from the newest down.
**Refresh** shows newer ones. A search reads the full text of what waits, a part at a
time, so that other messages are answered in between however long the list is. The page
asks on until it has something to show. The inbox loads the complete review of one
request when the owner selects it, and shows no decision button until that
review arrives. A refresh opens another request in its place only when the
service answers that it no longer waits (HTTP 410), never because it failed to
load. The agent CLI signs a 120-second transport request regardless of the inbox
wait. The owner challenge and signed decision each retain their 120-second limit
and cannot outlive the proposal. The decision's 120 seconds start when the agent
collects it.

Every refresh, and every passkey step as it is sent, takes the earlier list,
count, rules and passkeys off the owner page, so a slow or failed load shows
none of them. Other tabs of the same browser load again after a passkey step.
If the service doesn't confirm a sign-out, the page stays hidden in every tab
and after a reload, until the owner signs out again or asks to see it.

Reaching other tabs and lasting through a reload both need writable browser
storage (`localStorage`). Where the browser blocks it, an unconfirmed sign-out
hides only the page it was made on, until that page reloads, and other tabs
change only when they are refreshed. The page then says so. It stores no request
data there.

The existing proposal challenge binds the client, action, review, expiry and
policy revision. Only the proposing agent can poll `approval_status`. The raw
states for this kind are `pending`, `rejected`, `expired` and `approved`. A pending proposal
moves on to the new revision when a rule changes, and to `expired` when a passkey is
revoked. So does an approved one that wasn't collected yet. A declined proposal reads `pending` for as long
as the owner can still undo the decline (30 seconds), and `rejected` after that.
Nothing can approve it in between unless the owner undoes the decline first.
A proposal for the same effect as the client's own last one returns that proposal
instead of a new one while it is pending, while its approval wasn't collected, and for an
hour after the owner declined it. The reply has the original `proposal_id`, `review` and
`expires_at`. The `state` is `approved` where there is an approval to collect, and
`rejected` once a decline can't be undone any more. The reply itself collects nothing. A
client that wants two of the same external action needs two request digests.
A stop refuses new proposals with `the owner stopped new requests`. A blocked
client's messages all fail with `the owner blocked this agent`. A proposal that the owner
declines by rule fails with `the owner declines this request every time`. Asking again
doesn't help until the owner removes the rule or it ends. See
[When there are too many requests](owner-approval.md#when-there-are-too-many-requests).

After fresh user verification, the service records that the owner approved, with the
normal credential counters and audit records, and signs nothing yet. The client's next
`approval_status` before the proposal's expiry collects the decision. In one SQLite
transaction it checks that the approval still stands, spends one owner nonce and stores one
signed envelope in `external_approvals`, keyed by proposal ID. No grant or execution is
created. The raw `submit_approval` grant path rejects this kind even with a fresh owner
signature. An approved purchase is collected the same way, and gets its grant then. If the
signer can't be reached, nothing is spent and the client can ask again.

Every subsequent approved status returns the original `approval`, even after
restart or signature expiry. The signed lifetime ends at the earlier of the
proposal expiry and 120 seconds after signing. Polling cannot extend it.
An expired signature fails verification even if the stored outcome is approved.

`approval_record` gives the client the same answer and collects nothing. For an approval
that wasn't collected, it has `"collected": false` and no `approval` or `grant_id`. The
agent CLI uses it for `--audit`.

### How many requests can wait

The service answers one message at a time, so every agent waits while it lists the
owner's inbox. The limit comes from that. When the service starts, it times the
listing on the machine that it runs on and works out how many waiting requests it
can list in a tenth of a second. It divides that number equally between the two
queues of each registered client. For example, a machine that can list 40,000
requests in that time gives two clients 10,000 in each queue. A queue always holds at
least 32. There is nothing to set.

The share belongs to a registered key. The service verifies the signature on every
message, and refuses a key that isn't registered before it stores anything, so a
sender can't get more room by making up names. A full queue refuses that client's
next proposal for it and changes nothing for another client. The **Agents** view says
which agent has a full queue. Room comes back as requests are answered or expire. A
declined request keeps its place until its undo ends.

Every accepted client message stays in the audit record, so the database keeps
growing. The service refuses client messages while the disk has less than 256 MiB
free. The owner can still sign in, answer, stop and block then.

### Agent and offline commands

After provisioning, run from the agent's own private directory. Set
`REQUEST_DIGEST` to the issuer's digest of a unique request, including its
identity and exact intended effect. Set `PROPOSAL_ID` from the first JSON
result. The request Host must match the owner service's pinned origin.

```sh
signet agent-propose-external --endpoint http://localhost:4322/api/agent \
  --trust-config trust.json --agent-key-file agent.seed --issuer local-agent \
  --request-digest "$REQUEST_DIGEST" --document @review.txt --valid-for 3600

signet agent-approval-status --endpoint http://localhost:4322/api/agent \
  --trust-config trust.json --agent-key-file agent.seed --issuer local-agent \
  --request-digest "$REQUEST_DIGEST" --proposal-id "$PROPOSAL_ID"

# Save only the approval object (payload and signature) to approval.json.
signet external-verify --trust-config trust.json --approval @approval.json \
  --issuer local-agent --request-digest "$REQUEST_DIGEST"
```

Use `-` for stdin in place of either `@FILE`. The HTTP commands use a fresh
signed client request each time. The agent seed must be a 32-byte regular
file, mode 0600 in a 0700 directory, without symbolic or hard links. The
client accepts HTTPS or HTTP with an explicit port on localhost or 127.0.0.1
and requires the exact `/api/agent` path. It disables proxies and redirects.

If the service is pinned to `https://owner.example.test` but listens locally,
use `--endpoint http://127.0.0.1:4399/api/agent --host owner.example.test`
on both agent commands. Include the port in `--host` if it appears in the
pinned origin, for example `--host localhost:4399` for
`http://localhost:4399`. The override is restricted to loopback endpoints.
Only the HTTP Host header changes. The endpoint still determines the
connection destination. A Host mismatch produces `service refused the request
host` without exposing the service response. A proposal that the owner declines by rule
fails with `the owner declines this request every time`: that is the owner's answer, so the
agent can stop asking. Any other refusal reads `agent request rejected by service`.

Commands print one JSON object. Success gives `ok: true` and exit 0. Failure
gives `ok: false` with an error and exit 1. Proposing returns `proposal_id`, and
`client_key`, the agent's own key. Whoever proposes keeps that key with the request. When
[several agents are registered](owner-approval.md#give-each-agent-its-own-key), whoever
executes passes it to `external-verify` as `--client-key`, from its own record of the
request and never from what an agent says at that time.
Polling refuses a purchase or rule proposal in every state. For an external
proposal it returns `state` and, only after successful verification of an approved
response, `approval` and `verified`.

To retrieve a stored approval for audit, including after its signature
expired, add `--audit` to `agent-approval-status`. The result is marked
`audit_only: true` and `usable_for_execution: false` and gives the proposal
`state`. Only when `state` is `approved` does it also include `expired`,
which says whether the signed approval's lifetime has passed, and return the
original `approval` and its `facts`, checked at the approval's own
`issued_at`. For a `pending`, `rejected` or `expired` proposal the result has
no `expired` field, `approval` or `facts`. Nor has an `approved` one that wasn't
collected yet, which says `"collected": false` instead, and stays uncollected. The signature, authority,
client, issuer and request digest are still verified. It never returns
`verified`, and an executor must never accept an audit result as
authorization. Polling without `--audit` is unchanged and refuses an expired
approval. The offline command opens no database
or signer. Pass `--client-key HEX` to select a registered agent. It is required
when the trusted configuration names multiple agents.

For an audit, add `--at UNIX_SECONDS` to `external-verify` with the independently
recorded time of use. The check requires `issued_at <= at < expires_at` and
still enforces the maximum signed lifetime. Omitting the flag checks the
current time. Agent status uses the current time, except with `--audit`. Historical validity
does not prove when the issuer received or acted on the approval.

The library function
`signet::authority::verify_external_approval(&signed, owner_key, authority_id, client_key, issuer, request_digest, now)`
uses the owner domain and original payload bytes above. It checks the exact
external kind, scope, nonce format and lifetime, returning `nonce`, `issued_at`,
`expires_at`, `policy_revision` and the `document` digest. Time is Unix seconds.
A purchase or rule approval cannot verify as external.

**The requesting system must enforce one-time use.** Compare the returned
document digest with the bytes intended for review. Require an outstanding
request with the expected issuer, authority, client key and request digest. Atomically record the
nonce and reserve that request once before performing any effect. A stateless
offline check cannot see later revocations, policy changes or prior use. The
proposal ID and status string are transport metadata. Only the signed facts
authorize an external action. Signet neither executes external actions
nor maintains a consumption ledger for external decisions. The requesting
system must execute the action and maintain its own consumption ledger.

## Passes

An external approval is for one request, now. A pass is a yes in advance, for a machine that
can't reach Signet when the step comes up. The owner approves it once, with a passkey, and
one agent carries it. The machine that checks it needs only `trust.json` and a recent list
of the passes that the owner took back.

The agent asks with everything that the owner has to judge:

```json
{
  "holder": "<public key of the agent that will carry it>",
  "holder_name": "Agent on the build machine",
  "checker": "build-machine",
  "purpose": "Publish the notes while you are away",
  "action": "notes.publish",
  "parameters": {
    "place": {"one_of": ["staging", "production"]},
    "copies": {"up_to": 3},
    "comment": "any"
  },
  "uses": 2,
  "starts_at": 1800000000,
  "ends_at": 1800086400
}
```

- `checker` is the one place where it counts. That place also counts the uses.
- `parameters` names every parameter that the step has. A step with one more or one fewer
  is refused. `one_of` compares exactly, so `5` and `"5"` differ. `up_to` allows whole
  numbers from 1. With `any`, the owner reads that anything goes.
- It ends within 30 days, and the request for it ends no later than the pass would.

```sh
# The agent that will carry it makes its key once. This prints the public key, "holder" above.
# The key isn't registered with Signet, and its file never leaves that machine.
signet agent-key --agent-key-file carrier.seed

# A registered agent asks, then polls until the owner answered. Save the "pass" object.
signet agent-propose-pass --endpoint http://localhost:4322/api/agent \
  --trust-config trust.json --agent-key-file agent.seed --pass @asked.json
signet agent-pass-status --endpoint http://localhost:4322/api/agent \
  --trust-config trust.json --agent-key-file agent.seed --proposal-id "$PROPOSAL_ID"

# The checker gets the list now and then, from anywhere that has it. Save "withdrawn".
signet withdrawn-passes --endpoint http://localhost:4322/api/withdrawn-passes \
  --trust-config trust.json
# If someone carries the list over instead, check that it is the owner's.
signet withdrawn-passes --list @carried.json --trust-config trust.json

# For one step, the checker writes step.json, the agent signs it, and the checker decides.
signet pass-present --pass @pass.json --request @step.json --agent-key-file carrier.seed
signet pass-check --trust-config trust.json --checker build-machine --pass @pass.json \
  --request @step.json --presentation "$PRESENTATION" \
  --withdrawn @withdrawn.json --withdrawn-max-age 3600
```

The step names the pass, the checker, the action, its exact parameters, which use this is,
the checker's time and 64 random hex digits that are new each time:

```json
{"pass":"<its ID>","checker":"build-machine","action":"notes.publish",
 "parameters":{"place":"staging","copies":1,"comment":"first"},
 "use":1,"now":1800000060,"challenge":"<64 hex characters>"}
```

**The checker writes the step itself**, from what it is about to let happen, and never takes
one from the agent. **It counts the uses**: it records the next number durably before it
runs `pass-check`, and never gives the same one twice. A crash then costs a use and never
adds one. `pass-check` keeps no count. Anything but `"allowed": true` with exit 0 is a no.

`pass-check` refuses a pass that the owner's key didn't sign or that was changed since,
one that another agent shows, one for another checker, one that hasn't started, has ended,
is used up or was taken back, and any step outside the limits. It also refuses when the
list of withdrawn passes is missing, not signed by the owner, or older than
`--withdrawn-max-age`. A pass that the owner took back can work for that long, so choose the
time by what a step can do. A minute is the least, because Signet gives out one list for up
to 30 seconds. Clocks may differ by 30 seconds, and a pass ends by the checker's own.

Signet signs nothing for an agent that the owner blocked, whoever asked for the pass, and
declines what waits for it. It also refuses to ask about a number beyond 9007199254740991,
which a browser would show to the owner as another one. Give a text in its place.

A pass is an [agent-safe](https://github.com/jmcentire/agent-safe) token. Its limits are the
policy inside it, which Signet writes from the fields above and the owner's key signs
together with the holder's key. The agent never supplies policy text. A pass issues no
grant and can't pay, add a rule or change one.

## Exact grants and rule lifecycle

`prepare_purchase` accepts an executor-signed quote. It reads only stored rules,
never caller-supplied policy. It returns an opaque grant identifier when the
quote fits, or `requires_owner_approval`. The opaque grant is a stateful
capability, **not** a new `signet.cap.v1` token or a portable offline proof.

For purchases and rule mutations, `submit_approval` verifies an owner-signed `OwnerApproval`, client/audience/time,
global policy revision, exact mutation or quote, and a never-used approval nonce.
It issues a grant with at most the remaining owner/quote lifetime. The owner nonce
is spent at issuance, so the same approval cannot manufacture replacement grants.

`commit_mutation` accepts only a rule-mutation grant belonging to that agent.
Add requires a never-used rule ID; edit/remove require the exact current version.
Removed IDs retain tombstones to prevent remove/re-add replay. Content cannot be
changed at commit. Mutation, grant consumption, revision increment and audit record
share one transaction. What a mutation adds to the purchases that need no owner starts
only after the owner's [wait](owner-approval.md#when-a-changed-rule-starts-to-allow-more),
two days unless they set another. Until then `prepare_purchase` checks a purchase against
the rule from before the mutation as well, and answers `requires_owner_approval` with
`a rule change that allows this has not started yet`. The commit and `snapshot` give the
time as `allows_more_from`, in Unix seconds, or null when nothing waits. `snapshot` lists the
rules that exist, so for a removed rule only the commit gives that time. Rules that were
there before an update of the service count in full. An older version of the service doesn't
know of this wait and would let every change count at once, so before you go back to one, put
back each change that still waits. Every mutation invalidates all earlier unspent grants and
signed approvals of purchases and rule changes by advancing the global policy revision. A signed
external approval still verifies until it expires, because its check is offline. Proposals that still wait for
the owner move on to the new one, except those about the same rule and those that
revoke a grant. Revoke-grant is also
an exact, owner-approved mutation; it waits no longer than the grant lasts, refuses one that
has ended, and cannot undo an already reserved purchase.

There is no path from a purchase grant to rule mutation, from a rule grant to a
purchase, or from an agent request to key enrollment. Owner exceptions do not edit
standing limits. Rule management is not persistent blanket permission.

## Purchase boundary, replay and uncertain outcomes

Only the executor can `consume_purchase`, supplying both grant ID and the exact
purchase. It revalidates the signature, quote expiry, client, policy revision and
every purchase field. Consumption and durable execution reservation are one
SQLite `BEGIN IMMEDIATE` transaction, with WAL and synchronous FULL durability.
Concurrent consumers cannot both reserve a grant. Multiple grants for the same
quote cannot create multiple reservations.

The returned `execution_id` is the quote's stable purchase-intent ID and the
`provider_idempotency_key`. The executor must bind it to a **single user task**,
reuse it across uncertain retries, verify the exact current merchant quote,
then perform at most one provider action using provider-supported idempotency.
The agent cannot invent a new ID to bypass a consumed intent: the trusted executor
controls quote issuance and must keep a durable task-to-intent mapping. The core
cannot identify semantic duplicates hidden behind different executor-signed IDs.

The core returns `reserved`, never "purchased." It makes no merchant calls. A
provider adapter must use the exact merchant, item/pack, quantity, final total,
currency, terms and delivery conditions. The executor also owns verification of
the requirement/category claims; a model assertion that requirements are met is
not sufficient. Digests must resolve to the same reviewed, human-readable terms
in the trusted owner and executor surfaces. This core checks their exact binding,
not the truth of a merchant's description or fulfillment.

`complete_purchase` accepts only the authenticated executor and one terminal
outcome for a reserved execution: succeeded, failed or unknown. Only success
creates a receipt, derived from the stored purchase rather than caller-reported
amounts. Provider references are unique. Unknown/failed outcomes never restore
the grant or establish a baseline. Snapshot exposes the reserved purchase and
outcome for reconciliation. Terminal outcomes cannot be overwritten through this
adapter. Recovery/reconciliation after unknown outcomes needs a separate reviewed
operator/provider workflow; do not simply retry or forge a success receipt.

## Baselines and rule composition

- Matching spend rules use the strictest ceiling. No matching allowance means
  owner approval, not permission.
- A global or matching-category confirmation rule requires an exact owner
  approval even under the ceiling.
- A reorder rule references a completed executor-authenticated receipt and needs
  its own exact owner-approved addition or edit. Its baseline is that receipt's
  recorded total; there is no model-supplied "usual price".
- Every matching reorder rule must agree with the exact merchant, currency, item,
  description, quantity, requirements, terms and fulfillment. A cheaper or equal
  total qualifies. Higher totals or changed conditions require approval and cannot
  fall back to a looser general spending limit.
- An explicitly approved reorder is a separate scoped allowance; it may exceed a
  general limit, but never overrides confirmation rules. Show this precedence to
  the owner before signing the reorder rule.
- Buying at a higher or lower price does not mutate a baseline. A changed baseline
  needs another explicit edit, current rule version and completed receipt.

No aggregate budget, purchase-frequency limit, subscription lifecycle or
cross-merchant semantic deduplication is implemented. The $50 rule is a per-action
limit, not permission to claim a $50 daily budget.

## Remaining production gates

The locally implemented security boundary depends on an isolated trusted service
and separately authenticated owner/executor surfaces. Before live custody:

- Review the implemented passkey owner authentication, exact-action display and
  enrollment/revocation on real devices. Complete signing/client key rotation,
  deployment isolation and all-keys-lost account recovery. No real owner signer
  has been provisioned by this change.
- Protect the service account, configuration, executable and clock. This local
  SQLite store contains private rule/history/audit data in plaintext inside its
  private directory; it is not the encrypted vault or a substitute for at-rest
  encryption, operational access control and backup policy.
- Define rollback protection and disaster recovery. Restoring an old database can
  restore spent nonces; ordinary SQLite transactions do not defeat operator-level
  snapshot rollback. Never restore a live ledger without reconciling external
  execution history or introducing a new authority epoch/key boundary.
- Add provider adapters, durable task/intent identity, provider idempotency,
  receipt verification and uncertain-outcome reconciliation. No real provider
  credentials, accounts or merchant flows were exercised.
- Add remote authenticated transport, session binding, quotas/rate limiting,
  retention and monitoring, plus host-specific mandatory confirmation and review.
  Current audit entries preserve signed inputs but are not an externally anchored,
  tamper-proof log. Rejected transactions leave no committed audit entry.

The old generic `signet.cap.v1` issuance path remains fail-closed. This service's
ledger is scoped to its own grants; it must not silently enable legacy one-time
tokens or bypass Tier 3 live-auth requirements.

## Recovering a raw approval submission

If `SubmitApproval` loses its reply, an agent-signed `SubmittedApprovalStatus { owner_nonce }` retrieves the original client-bound grant ID and current status. It does not create a replacement grant. Another agent or executor cannot query it. The durable receipt survives reopening the database; consumed, revoked, stale and expired grants remain unusable. Owner-app proposals have their own status path.

The newer native JSON rings service and recovery semantics are documented in [R2 persistence](r2-persistence.md); it is not yet wired into this SQLite owner HTTP service.
