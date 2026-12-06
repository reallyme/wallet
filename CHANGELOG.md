# Changelog

All notable changes to the Wallet Rust crates and wire contract are recorded here.

## 0.3.2

### Added

- Add the canonical full-record inventory profile, atomic credential-import storage contracts, and read-only Wallet Unit/profile installation checks. Hosts must commit the complete credential and exact replay result together.
- Add standalone protobuf credential-offer request and response contracts with an explicitly installed executor capability.

### Changed

- Update compatible dependency requirements to SSI 0.8.4, JOSE 0.8.3, COSE 0.5.2, Crypto 0.5.3, ZK API 0.4.2, and OpenID4VCI/OpenID4VP 0.4.2; retain Codec 0.4.7.
- Use release-readiness 0.9.17 and verify the dependency requirements in the exact crate archives before uploading package evidence.

### Security

- Reject issuance commits with mismatched issuers, holder keys, notification endpoints, or encrypted-record schemas before persistence.

## 0.3.1

### Changed

- Use compatible caret requirements for ReallyMe libraries while retaining exact validated lockfile and schema provenance pins.
- Update SSI dependencies to 0.8.3, Crypto to 0.5.2 with stable SLH-DSA 0.2.0, and OpenID4VCI/OpenID4VP dependencies to 0.4.1.
- Bound retries for rate-limited registry provenance checks while preserving checksum and source verification.
- Use release-readiness 0.9.14 and share an isolated Cargo build cache across the exact reviewed archive set.

## 0.3.0

### Added

- Add the protobuf `ImportCredential` operation and an explicitly configured live verification capability for issuer and holder binding before encrypted credential admission. Raw record writes remain disabled.
- Bind import receipts to exact request bytes, the Wallet Unit, credential identifiers, holder key, format, and trusted verification time; preserve lifecycle checks and durable idempotency across retries.
- Allow HTTP hosts to supply a configured Wallet runtime.

### Changed

- Generated operation and result enums have a new import variant. Rust consumers with exhaustive matches must handle it.

## 0.2.1

### Security

- Reject clear revocation-list evidence for suspended credentials without changing their status or evidence timestamp. Reinstatement requires authenticated suspension-list evidence; revoked credentials remain revoked.
- Add inventory and conformance regressions for status-list purpose checks and evidence timestamp preservation.

## 0.2.0

### Changed

- Generate guarded Wallet contracts with ReallyMe Buffa 0.1.3 and refresh imported SSI and Crypto schemas.
- Store request-bound replay outcomes and presentation reconciliation records as versioned protobuf messages.
- Preserve precise execution, provider, consent, attestation, and recovery errors across protobuf boundaries.
- Update the dependency cohort to Crypto 0.5.1, Codec 0.4.7, SSI 0.8.0, ZK API 0.4.1, and OpenID4VCI/OpenID4VP 0.4.0.
- Require Rust 1.100 for every public crate.

## 0.1.2

### Changed

- Updated OpenID4VCI dependencies to 0.3.2 from crates.io, with matching schema and registry source provenance.
- Updated the manual Wallet conformance caller to Identity Conformance 0.2.0.

### Security

- Validate DID, portable-key, and hardware-key record identifiers before provider reads or deletes, rejecting malformed and oversized input before host side effects or request allocation.
- Keep traversal-validation scratch buffers bounded and zeroized on the stack.
- Added hostile-provider regression tests for record substitution, malformed responses, revision conflicts, and invalid identifiers, plus borrowed-identifier fuzz checks.

## 0.1.1

### Changed

- Updated the Rust dependency graph to SSI 0.6.2, ZK 0.3.2, and OpenID4VCI and OpenID4VP 0.3.1, using crates.io packages.
- Updated imported protobuf source provenance and registry release provenance for the new dependency cohort.

### Security

- Wallet Unit Attestation technical validity must be strictly less than 24 hours, including acquisition, restoration, rotation, and verification after protobuf decoding.
- Added regression coverage connecting SSI satisfaction plans to all three Wallet Provider policies for unregistered requested attributes, preserving warnings and enforcing the authorized disclosure scope.
- Added protobuf boundary tests for policy decision values, rejected unknown values, and preserved consent request bindings.

## 0.1.0

First public release.

### Added

- Added signed-request consent regression tests through the public OpenID4VP verifier, including expiry, request changes, and shared replay claims for ordinary consent and receipts.
- Added authenticated recovery and migration retries that require provider reconciliation, fresh evidence, atomic revision checks, and preserved Active/Suspended resume state.
- Seventeen Wallet Rust crates: domain types, credential inventory, Wallet Unit lifecycle, consent, attestation, storage and keystore boundaries, issuance and presentation flows, rendering, protobuf schema and codecs, runtime, provider adapter, HTTP adapter, and an optional ZK integration.
- The `reallyme.wallet.v1` operation and provider protobuf contract, with bounded binary and ProtoJSON codecs.
- Source and package policy checks, conformance fixtures, fuzz targets, and release archive attestation.

### Security

#### Lifecycle and runtime

- Every Wallet Unit lifecycle event after provisioning begins needs authority verified by the host. Evidence time must equal transition time and may not precede the current state. Transitions in the same second are allowed; the lifecycle store must refuse any evidence identifier it has already committed, so earlier evidence cannot be replayed.
- Lifecycle requests must name the Wallet Unit the backend is bound to.
- Once withdrawal or deletion begins, credential records and flow snapshots can no longer be read. Transaction history stays readable, and a deleted unit can still erase leftover records.
- Withdrawn and deleted units record no new transaction history other than erasure entries. Transaction-log appends are rechecked against the unit's lifecycle state on replay.
- Trusted time comes from a host-injected clock or the provider's `ReadTrustedTime`. Neither the provider backend nor the HTTP adapter reads the system clock.
- Mutating operations need an idempotency key bound to the request digest. A replay is released only when it answers the retried operation, and a once-only copy claim never replays its copy.
- v1 operations the runtime cannot execute safely are refused before any key check or journaling, with `RUNTIME_ERROR_REASON_OPERATION_UNSUPPORTED`. A provider that lacks a capability reports `RUNTIME_ERROR_REASON_PROVIDER_CAPABILITY_UNSUPPORTED`.
- Presentation copies are refused for missing, suspended, revoked, or deleted credentials. A copy burned while its credential became inactive is reported as `RUNTIME_ERROR_REASON_CLAIMED_COPY_DISCARDED`.
- Revision zero is refused for flow snapshots and for key-storage compare-and-swap calls.

#### Consent and presentation

- The consent nonce and request digest are derived from the verified OpenID4VP request. Consent claims are keyed on the verified `client_id`, so different spellings of one verifier share a nonce namespace.
- Requested attributes that a relying party did not register are reported for a user warning on online, proximity, and receipt paths. The Wallet Provider's `UnregisteredAttributePolicy` then allows them, keeps registered attributes only, or rejects the request (ARF EW-DM-44-027, legacy RPRC_21). The warning is recorded in the consent decision, which the capture and any receipt must carry.
- Consent, registration, and contact deadlines are exclusive.
- An expired request, an expired consent, and a changed request each have their own reason rather than a generic failure.
- A consent store that cannot keep receipts must refuse them with `ReceiptUnsupported`; it may not drop them.
- Consent claims carry the namespace and the deadline after which every capture of the request is refused, so stores can prune claim markers by trusted time. Plain and receipt captures of one request share one claim.
- Presentation state is opaque, and each stage can be entered only from the one before it.

#### Issuance

- Exact credential request bytes are kept across retries. An issuer refusal is reported as such, so a new request can be recorded; any other failure is reported as uncertain, and that request is not sent again from the same session.
- Deferred polling follows the issuer interval, an attempt budget, and a maximum wait.
- The Wallet Unit Attestation cannot be replaced after token exchange.
- Restored sessions keep their nonce bindings, and consent states without consent evidence cannot be restored.
- Reissuance cannot reactivate a suspended credential, and the replacement must keep status-list coverage.
- Credential status commits reject source times later than trusted time.

#### Attestation and keys

- Wallet Unit Attestation rotation needs fresh key evidence checked against a Wallet-issued challenge. The replacement must carry that evidence and the same key.
- Restored attestations are verified against the expected key.
- Key custody is authenticated through the attestation verifier.

#### Logs and storage

- Transaction logs are checked against the durable head, and duplicate entry identifiers are rejected. Log and QTSP records dated more than 60 seconds ahead of trusted time are refused.
- Decoding is bounded by message size, element memory, and transaction-log attribute count.
- Validated types wipe their contents when dropped and have no public `zeroize()`, so they cannot be wiped into values their constructors refuse.
- Identifiers and key handles refuse `..` segments, including ones hidden behind nested percent-encoding. Other percent-encoding is accepted.
- The storage trait documentation states the atomicity each store must provide.

#### Rendering and adapters

- QR text refuses script, data, local-file, and cleartext `http` schemes, control and bidirectional characters, invisible format characters, and leading or trailing whitespace. Wallet schemes and plain text are accepted.
- Apple pass assets must be valid PNG images with plain lowercase names, up to 1,048,576 pixels each.
- Google Wallet save JWTs are built from Wallet-owned claims and must be RS256 compact JWS over exactly those claims.
- The HTTP adapter accepts one content coding and fails closed after a backend panic.
- The OIDF harness checks callback origins for every request transport, bounds concurrent launches, and compiles its dependencies only with `oidf-conformance-harness`.
- ZK presentations require the production proof suite. ZK artifacts are bound to their circuit revision and creation time, and prepared artifacts have a bounded lifetime.
