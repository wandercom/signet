# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- External owner approvals: an agent can ask the owner to approve an action
  that another system will carry out. The owner reviews the exact request in
  the inbox and approves with a passkey; the approval is a signed, 120-second
  decision that the executing system verifies offline and must use only once.
  External proposals can wait 60 seconds to 24 hours and have their own pending
  limit of 32 per agent, separate from purchases and rule changes. The owner
  inbox counts and reaches every waiting request instead of only the newest 32.
  It lists short summaries a page at a time, takes turns between agents, and
  loads the full text of the request the owner selects.
- New commands: `owner-bootstrap`, `agent-propose-external`,
  `agent-approval-status` (with `--audit` for retrieving a stored approval that
  is not usable for execution) and `external-verify`. Their errors are JSON.
- Passes: the owner can give one agent a yes in advance, for one named place, with limits on
  every parameter, a number of uses and an end. A machine that can't reach Signet checks it
  with the owner's public key. The owner can take it back. New commands:
  `agent-propose-pass`, `agent-pass-status`, `pass-present`, `pass-check`,
  `withdrawn-passes` and `agent-key`.
- macOS owner-service installer and uninstaller. The installer shows the
  enrollment invitation only after the public address is confirmed to be
  behind the login gate, and stops without showing it on an open page or when
  the invitation expires first.
- CI runs the installer tests with ShellCheck on macOS, the owner inbox
  escaping test, and a Chrome test of the inbox at desktop and phone sizes.
- Add `signet-passkey`, the protocol core for approving a passkey request from a
  phone when the computer that asked is elsewhere: signed and HPKE-sealed
  request/response, one-time pairing with a confirmation code, the WebAuthn
  site-binding check, and reference phone and computer sides. Verified end to
  end against webauthn-rs. Software keys only, and no phone app, so it cannot
  be used yet. Design in `docs/remote-passkey.md`.
- Record the proposed rules for dealing with other parties' agents in
  `docs/open-work.md`.
- Add `scripts/dependency_provenance_check.py`: advisory and malicious-package
  lookup for every locked package, plus source-match, checksum and release-age
  checks for added ones, or for all with `--all`. Hold hpke and psl at
  releases that were at least 14 days old when they were added. Record the hand
  review of the 30 packages whose published files do not match their repository
  byte for byte.
- Add `signet-passkey-relay`, a store-and-forward mailbox for sealed passkey
  requests and responses. Requests are signed by device keys, senders are listed
  by the recipient, and nothing is kept on disk. Not deployed.
- Add `signet-passkey-desktop` and its `signet-passkey` program: setup, pairing
  with a typed confirmation code, per-site routing, and the Chrome
  native-messaging host. Reaches a relay over HTTPS, or over plain HTTP on the
  same machine only.
- Add `extensions/passkey-chromium`, a Chromium extension that sends a page's
  passkey calls to the phone or hands them back to the browser, and
  `make passkey-e2e`, which exercises the whole chain in Chrome with a phone
  simulator.
- Pairing tickets carry the relay's address, and the pairing reply authenticates
  it.
- Fix faults found reviewing the remote passkey code, none of it released:
  - Someone who saw a pairing ticket could make a device that showed the same
    confirmation code as the owner's phone. The phone's reply is now sealed to
    the computer and the code depends on a random value inside it. The relay
    refuses a second reply to a ticket after the first is collected.
  - An approval given after a request expired was still signed.
  - The owner was not told when a computer asked for a weaker kind of key.
  - Pairing a computer twice left the first pairing working after the second
    was removed.
  - Names supplied by a page could contain line breaks and marks that reorder
    text on the approval screen.
  - A page could ask the extension for the names of the computer and phone, read
    relay addresses and storage errors, skip the rule that a person must have
    interacted with it, and start any number of local programs.
  - Calls that ask for no prompt reached the phone. Options too large for the
    relay, and user handles of the wrong size, failed instead of going to the
    browser.
  - The relay had no limit on the memory all messages take together.
  - Setup accepted a computer name that pairing refuses, which left a computer
    that could never be paired.
  - Setup that was killed partway left a machine key without settings, and every
    later setup refused. It can now be run again. A key that is in place is
    still never replaced.
  - Setup changed the permissions of a folder that was already there. It now
    refuses one that is open to other accounts, belongs to one, or is a link.
  - A passkey was registered with a site even when the computer could not record
    that its sign-ins go to the phone. A sign-in put back a site that had been
    removed while the phone was being asked.
  - Calls handed back to the browser used up a page's requests to the phone.
  - A person could be asked twice for one call, on the phone and by the browser,
    when the extension or the local program stopped before it had said that the
    phone was asked, gave an unreadable answer, or answered a busy page late.
    Now only a clear "not for the phone", or proof that the request went
    nowhere, gives a call to the browser. A sign-in the phone has no passkey for
    now fails and says how to leave the site's sign-ins to the browser.
  - A computer that was already waiting for an answer deleted messages from a
    phone paired in the meantime. A stopped relay kept its messages in memory.
  - The extension ran on every `https` page, where it could create a passkey for
    a real account. It now runs on `http://localhost` only.
  - The extension ignored extensions that a site insists on, kept listening to a
    page's abort signal after a call, and noticed pairing and unpairing only
    after a reload.
  - On Linux the browser manifest ignored `XDG_CONFIG_HOME`, and a program path
    that is not UTF-8 caused a panic.
  - A reviewed source difference hid other findings about the same dependency,
    and the check and the browser test ignored cargo's configured folders. A
    review now covers one archive and the exact differences found in it. The
    check skipped a dependency that changed its source or checksum and kept its
    version, and did not find files whose names are not ASCII.
  - Pairing the first phone again sent requests to the next one, and unpairing by
    a name that several phones share removed them all.
  - On Linux the browser host could open other settings than the ones it was
    installed with when `XDG_CONFIG_HOME` was set. A relative
    `XDG_CONFIG_HOME` made the settings depend on the working directory. The
    browser manifest ignored `CHROME_CONFIG_HOME`.
  - A change to the settings could be lost in a power failure after it was
    reported as saved.
  - If the local program stopped while the phone was being asked, the browser
    asked too. Calls that want an answer at once, or also accept a password or
    another sign-in, went to the phone, as did options that name an unknown
    credential type.
  - A relay set to accept very large messages could take one it could never
    deliver, which blocked the mailbox.
  - A program killed while saving settings made calls fail for the next ten
    seconds.
  - A pairing ticket's secret appeared in debug output, and some copies of keys
    were not cleared from memory. The confirmation code was not compared in
    constant time.
- Restore cryptographic test execution under the maintainer's production-secret
  prohibition. Gitleaks scans repository content; generated test keys remain
  permitted, and denial probes exercise the local execution gate.
- Pin agent-safe-spl to the existing lockfile revision so source installation
  does not depend on the upstream default branch. Document locked installation.
- Update compatible anyhow and rand patches to clear RustSec warnings; align
  checked division with current Clippy without changing policy thresholds.

## [0.3.0] - 2026-08-24

### Security

- **Capability verification hardening** (#5): the false PASETO claim is replaced by a named Signet generic capability envelope with strict Ed25519 verification. Exact-context acceptance binds issuer, domain, purpose, amount/currency, and a consistent issuance/not-before/expiry window. Signature-only parsing stays private so decoded claims cannot be mistaken for authorization.
- **Fail-closed issuance**: unsigned MCP/SDK issuance and the legacy CLI/SPL path that previously exported signer material now fail closed. `generate_spl_capability` is deprecated until a custody-controlled issuer integration exists.
- **CI key quarantine** (#4): a repository-wide `no-key-material` scan gates every CI job, quarantining key-bearing test execution.

### Added

- **Delegated-provider acceptance contract** (`signet-cred::delegated_provider`): acceptance-only `signet.delegated-provider.v1` envelope for exact credential-free provider scope. Requires issuer, audience, workload, exact purpose, channel, request fingerprint, single-use budget, provider-attempt budget, and applied issuer/rotation policy metadata; enabled connector IDs act as a ceiling — verified scope may narrow but never widen.
- Fly.io deploy config, Caddyfile, docker-compose, and Claude Desktop setup docs.
- `PRIVACY.md` and a privacy policy page for Claude Code plugin verification.
- `REVIEW.md` automated review checklist.
- Merge-friendly `.kin/` project knowledge graph with structured merge driver (#1).

### Changed

- `test_journey_spl_capability` now asserts the fail-closed issuance contract instead of the removed legacy success path.

## [0.2.0] - 2026-02-28

### Added

- **Credential Decay Model** (`signet-cred::decay`): Composable, all-optional decay mechanisms — TTL, use count, rate limiting with grace periods, multi-phasic transitions. Credentials carry decay configuration from birth, checked at presentation time.
- **Authority Credential Protocol** (`signet-cred::authority`): Authorities push credentials to users. Users accept by counter-signing (double-sign). Credential key is `(authority_pubkey, user_signet_id)` tuple — two authorities can independently assert about the same user. Multi-authority chains (e.g., state issues, DMV counter-signs).
- **Credential Revocation** (`signet-cred::status`): Both authority and user can revoke credentials. Revocation is immediate, permanent, and idempotent. `RevocationInfo` tracks who revoked, when, and why.
- **CLI Credential Commands**: `signet credential accept`, `reject`, `list`, `show`, `revoke`, `refresh` — full lifecycle management from the command line.
- **Passkey/FIDO2 Support** (`signet-vault::passkey`, feature-gated): `PasskeyAuthenticator` trait for hardware-backed Ed25519 root keys. `PasskeySigner` implements `Signer`. Private key never leaves the authenticator.
- **HTTP Authority Endpoints**: `POST /cred/offer`, `GET /cred/offers`, `POST /cred/accept/{id}`, `POST /cred/reject/{id}`, `POST /cred/revoke/{id}`, `GET /cred/status/{id}` — full authority credential flow over HTTP with signature verification.

### Changed

- Test count: 997 → 1,050
- Line count: ~30,000 → ~38,000
- `signet-cred` now includes `ed25519-dalek` dependency for authority signature verification

## [0.1.0] - 2026-02-27

### Added

- **signet-core**: Shared types (`Tier`, `Timestamp`, `SignetId`, `DomainId`) and traits (`Signer`, `StorageBackend`, `AuditChainWriter`)
- **signet-vault**: BlindDB storage model with client-side addressing and encryption, BIP39 mnemonic generation, SLIP-0010 Ed25519 key derivation, AES-256-GCM envelope encryption, three-tier key hierarchy, hash-chained audit log, SQLite and in-memory storage backends
- **signet-policy**: XACML-for-individuals policy engine with PERMIT/DENY/ANOMALY three-way decisions, deny-override combining, six-tier actor classification, MAC-protected pattern tracker
- **signet-notify**: Webhook authorization channel with HMAC-SHA256 signatures, challenge registry, circuit breaker, scope subset validation
- **signet-cred**: Credential issuance supporting SD-JWT VC and BBS+ formats, Pedersen commitments for numeric attributes, five-state credential status machine, one-time credential consumption via atomic CAS
- **signet-proof**: Typestate proof pipeline (ProofRequest -> ProofPlan -> ProofBundle -> BoundPresentation), SD-JWT selective disclosure, BBS+ unlinkable proofs, Bulletproof range proofs, domain binding
- **signet-sdk**: Developer verification SDK with four primitives: `verify`, `requestCapability`, `checkAuthority`, `parseCredential`
- **signet-mcp**: MCP server with sequential middleware pipeline, five MCP tools, OAuth 2.1 + PKCE session provisioning, JSON-RPC 2.0 dispatcher
- **signet**: CLI binary with `init`, `serve`, `vault-status`, and `audit` commands

### Security

- Constant-time comparisons (`subtle::ConstantTimeEq`) for all CAS and authentication operations
- OS-level entropy (`OsRng`) for all cryptographic randomness
- `Zeroizing<>` wrappers on all secret key material
- BlindDB relational opacity: server stores only opaque hashes and ciphertext

[0.3.0]: https://github.com/jmcentire/signet/releases/tag/v0.3.0
[0.2.0]: https://github.com/jmcentire/signet/releases/tag/v0.2.0
[0.1.0]: https://github.com/jmcentire/signet/releases/tag/v0.1.0
