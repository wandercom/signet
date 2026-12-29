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
