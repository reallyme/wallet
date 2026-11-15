# Wallet formal verification

Wallet uses [Kani][kani] to check production Rust decisions over symbolic
inputs and [TLC][tlc] to explore concurrent storage operations in a finite
TLA+ model. The existing state-machine conformance tests exercise longer
command histories through the public Wallet APIs.

## Verification scope

| Check | Property | Scope |
| --- | --- | --- |
| Lifecycle operation permissions | Every lifecycle state and regulated operation obeys the permission policy. Inactive units cannot sign or present. | All declared states, operations, and failure origins. The check takes the state as input. |
| Lifecycle transitions | The transition policy cannot reactivate a withdrawn or deleted unit. A recovery or migration retry requires reconciliation, and completion restores only an active or suspended state recorded before the operation. | All declared states and events, all resume and failure origins, and both reconciliation outcomes. |
| Lifecycle evidence binding | Transition and successor validation require evidence for the same Wallet Unit, event, and update timestamp. The update cannot precede the stored timestamp or reuse the predecessor's evidence identifier. The evidence kind must fit the event and, for failure, the pending operation. | All declared states, events, evidence kinds, accepted timestamps, and digest lengths. Symbolic labels represent identifier equality. Same-second transitions with distinct evidence are accepted when the state transition is valid. |
| Lifecycle trusted time | The runtime requires evidence no older than 60 seconds on admission and again before the storage call. Trusted observations cannot precede the stored timestamp or move backward between checks. A retry receipt also requires fresh evidence at issuance and a fresh decision at use. | All accepted timestamps, including equality and the 60-second boundary. Runtime tests exercise the backend call sequence and verify rejected requests leave the stored state, revision, and evidence unchanged. |
| Lifecycle storage | Only one writer can commit at an observed revision. Each evidence identifier can commit once. A crash before commit leaves both durable writes unchanged. A crash after commit preserves the new record and its evidence even when the acknowledgement is lost. | One existing Wallet Unit, two writers, three evidence identifiers and separate staging, commit and acknowledgement steps. Provider tests exercise independent SQLite connections, a duplicate from earlier history and process exits at transaction boundaries. |
| Lifecycle checkpoint restore | An activated checkpoint retains the active lifecycle history and every consumed evidence identifier. A compatible unpublished suffix can be rebased. A completed candidate is checked again before activation. | One Wallet Unit, two installers, three evidence identifiers, and atomic record and evidence pairs on a linear lifecycle history. SQLite tests also cover a checkpoint with matching lifecycle state and different evidence history. |
| Credential import binding | Issuance admits a verifier-produced record only when its metadata issuer, holder key, and receipt time match the issuance session. Each expected proof key can be used by only one record in the batch. The operation wire rejects direct record writes and serialized status claims. | All accepted timestamps and symbolic identifier equality. The key reuse proof exercises two distinct keys. Tests cover verifier refusal, receipt mismatches, duplicate record IDs, and the wire boundary. |
| Credential status evidence | An update requires the exact credential identifier and its authenticated status source issuer, list identifier, and entry index. Future, expired, and rolled-back observations are refused. A signature verifier failure cannot be treated as authenticated suspension or revocation. | Full-width list identifiers and indices, all accepted timestamps, and all credential statuses. The proofs cover the inventory checks. Signature verification and interpretation of the signed bit belong to the injected verifier and the status-list library. |
| Inventory selection | A presentation copy can leave the runtime only if the exact parent credential is active at the same inventory revision before and after the claim. An inactive, mismatched, or replaced parent blocks release. | All credential statuses and full-width revisions. Identifier equality uses symbolic labels. Selection consumes the committed status of an authenticated record. Verifier provenance, any provider-specific live status policy, and atomic claim and reuse checks are provider obligations. |
| Attested presentation signing | The attestation-required P-256 entry point checks active lifecycle, the Wallet Unit and enrolled key handle and generation, OpenID4VP presentation purpose, and matching algorithm, custody and authenticated public-key thumbprint before signing. The provider receives the Wallet Unit and thumbprint with the exact prehash. Wallet releases a signature only after verification against that key and digest. | Kani checks the policy and identity guards using all purposes, algorithms, custody outcomes, timestamp values and thumbprint bytes. Lifecycle authorization is covered by the lifecycle operation proof. Tests exercise the signing entry point and injected verifier. |
| Key attestation binding | Hardware evidence must match the challenged handle and nonzero challenge. Attested signing requires evidence issued after key creation or at the same second, with age at most 300 seconds. Wallet Unit Attestation restore and issuance check the intended key against authenticated evidence. | Full challenge and thumbprint bytes, all accepted timestamps and symbolic identifier equality. The proofs assume trusted time and provider authentication of signed fields. |
| Consent freshness | Capture requires a current entitlement, a current request and registration when supplied, and approval timestamped at the trusted capture time. | All accepted timestamps and both optional expiry inputs. |
| Entitlement enforcement at preparation | Expired, empty, and oversized entitlement requests fail closed. Strict rejection refuses unregistered requests. Registered-only narrowing removes unregistered attributes, preserves the warning, and refuses to empty an action or change a derivation. Warn-and-allow retains the original scope and reports the warning. | The proof checks all accepted timestamps, symbolic scope lengths, and all three provider policy decisions. Membership uses one registered label and one requested label. Narrowing checks zero or two scope labels against one unregistered label. Integration tests cover preparation and action limits using Wallet types. Registration authentication and predicate validation are outside these proofs. |
| Offered action binding at capture | One offered action must match the selected kind, attribute set, derivation identifier, and ordered derivation inputs. A selection cannot combine fields from different offers. | Three representative offers and a symbolic selection with two attributes, any current action kind, an optional derivation identifier, and zero or two derivation inputs. Integration tests exercise concrete typed inputs and verify that mismatches reach no store claim in plain or receipt-backed capture. |
| Holder approval and store failures | Policy-denied or holder-rejected decisions fail closed. The plain capture path reports a consumed nonce as replay and maps other store claim failures to an unavailable store. | All current policy decisions, holder decisions, and store error cases. |
| Final OpenID4VP request binding | Final authorization requires the captured verifier nonce, canonical request digest, and the same authenticated signer fingerprint or absence of signer evidence. | All digest and fingerprint bytes and signer-presence combinations. Symbolic labels exercise matching and mismatching nonce identities. Request verification and digest construction occur before this check. |
| Final receipt context | Receipt-backed disclosure requires the approved context digest and a trusted time from capture up to the exclusive expiry. | All digest bytes and accepted timestamps. Signed-request and reader tests exercise the public entry point. |
| Final disclosure scope | Only disclosure and derivation approvals can authorize a response. Revealed attributes must be unique and belong to the selected action. Derived attributes require an explicit reveal mode. Oversized scopes fail before inspection. | Two approved attribute labels, zero to three response labels, and all action kinds and derivation modes. Separate checks exercise the size limit and the public signature and seal rejection paths. |
| Consent store contract | One durable commit and at most one success response per namespace and nonce. A supplied receipt commits with the claim, unsupported receipts leave no claim, and restart preserves the marker during retention. | Two workers and two keys per configuration, with both capture modes and two request digests per key. One configuration varies the nonce and the other varies the namespace. Trusted time closes one shared retention window. Pruning can then remove markers while receipts remain. |

The [TLA+ model](ConsentCapture.tla) specifies the obligations in
[`ConsentCaptureStore`](../../crates/storage/src/consent_capture.rs). Concurrent
calls to a storage implementation must refine the atomic commit in the model.
The model allows a commit to survive a crash or a lost response before Wallet
receives authorization. A reported pre-commit failure leaves durable state
unchanged. Later preparation under a fresh deadline and the concrete backend's
transaction, clock, and recovery behavior require separate verification.
The [lifecycle storage model](LifecycleStorage.tla) specifies local transaction
semantics for [WalletLifecycleStore](../../crates/storage/src/store.rs).
Hardware power loss, sync, checkpoint restore, and the operation idempotency
journal are outside the model. Evidence authenticity and the clock source
remain provider obligations.

The [checkpoint model](LifecycleCheckpoint.tla) covers the durable baseline,
completion and activation boundaries. It treats a crash between those
boundaries as a stuttering step. The active projection must retain the history
of lifecycle updates already visible to the wallet. A second installer can
advance that history while an older candidate is completed but inactive. With
both guards removed, TLC finds a replay of consumed evidence. With only the
activation guard removed, TLC finds a rollback after competing installs.
The model treats authenticated checkpoints as inputs and tracks history once
it has become visible in the local projection. Fresh-replica head selection,
publication outbox ownership between installers, and concurrent remote
lifecycle forks require separate verification.

The attestation-required signing API relies on a policy loaded from trusted
enrollment and on injected hardware and signature verifiers. The pre-existing
P-256 signing helper delegates key ownership, purpose and policy to the
provider. Platform enforcement, verified public-key resolution and private-key
isolation remain provider obligations.

## Run locally

Use Kani 0.68.0 and the TLC 1.7.4 release jar with Java 21. The
[CI workflow](../../.github/workflows/formal-methods.yml) pins the downloaded
tool artifacts and runs the same checks on pull requests and relevant pushes
to `main`.

```sh
cargo install --locked kani-verifier --version '=0.68.0'
cargo kani setup
cargo metadata --locked --format-version 1 > /dev/null
cargo kani --lib --package reallyme-wallet-lifecycle
cargo kani --lib --package reallyme-wallet-runtime
cargo kani --lib --package reallyme-wallet-flows
cargo kani --lib --package reallyme-wallet-inventory
cargo kani --lib --package reallyme-wallet-keystore
cargo kani --lib --package reallyme-wallet-attestation
cargo kani --lib --package reallyme-wallet-consent
git diff --exit-code -- Cargo.lock
```

Run TLC from the repository root with `TLC_JAR` set to the absolute path of the
[release jar][tlc-release].

```sh
(
  cd docs/formal-methods
  java -XX:+UseParallelGC -Xmx1g -jar "${TLC_JAR:?set the full path to tla2tools.jar}" \
    -workers 2 -metadir ../../target/tlc ConsentCapture.tla
  java -XX:+UseParallelGC -Xmx1g -jar "${TLC_JAR:?set the full path to tla2tools.jar}" \
    -workers 2 -metadir ../../target/tlc-same-nonce \
    -config ConsentCaptureSameNonce.cfg ConsentCapture.tla
  java -XX:+UseParallelGC -Xmx1g -jar "${TLC_JAR:?set the full path to tla2tools.jar}" \
    -workers 2 -metadir ../../target/tlc-lifecycle LifecycleStorage.tla
  java -XX:+UseParallelGC -Xmx1g -jar "${TLC_JAR:?set the full path to tla2tools.jar}" \
    -workers 2 -metadir ../../target/tlc-checkpoint LifecycleCheckpoint.tla
)
```

## Run the lifecycle provider tests

Pass the parent directory containing local Git checkouts of VaultWallet, Vault,
VaultKit and VaultSync. The runner prints the commits under test and uses a
temporary copy of their committed sources and the current Wallet commit. It
enables a row-insert hook in the staged SQLite adapter to exit the test process
after the record write, after the evidence write, and after the committed pair.
Each case reopens SQLite and checks the exact lifecycle record and evidence,
as well as the operation and outbox counts. A separate test uses a SQLite
trigger to fail the evidence append after the record write.

```sh
bash docs/formal-methods/run-lifecycle-provider-tests.sh /path/to/reallyme-checkouts
```

The lifecycle CI job checks the TLA+ model. The cross-repository provider suite
uses the local checkouts passed to the runner.

With the VaultWallet and VaultKit `formal-methods` branches checked out, the
runner exercises the production history guard, retirement transaction, and
recovery journal reconciliation through the provider's checkpoint tests.
For the earlier provider baseline it
applies the [original guard](provider/checkpoint_history_guard.rs) to the
staged SQLite adapter. Both implementations require the exact writer, sequence
and canonical commitment of every active materialized operation after rebase
and again before activation. The guard relies on logical checkpoints retaining
the full history of materialized operations.

The separate control uses VaultWallet's pre-guard revision `b1cefbe895fb` and
synthetic checkpoint metadata. It reproduces rollback and evidence reuse at the
SQLite installer boundary. VaultKit separately model-checks and tests
checkpoint reselection. Repeated offers of a retired checkpoint keep the
expansion pending and allow head polling to continue. VaultKit stages a
replacement only when its proof matches the checkpoint in the exact
trusted head. Progress requires the authenticated successor head and its
valid checkpoint proof to become available.

```sh
bash docs/formal-methods/run-lifecycle-provider-tests.sh /path/to/reallyme-checkouts --checkpoint-control
```

VaultKit also verifies fresh-replica checkpoint selection. The enrollment
or recovery path supplies an independently authenticated head commitment.
The replica pins that head before sync and rejects a correctly signed
replay below it. The model covers initial pinning, restart, delayed
enrollment retries, and checkpoint selection. The Vault control-state
transaction and the freshness of the enrollment anchor are inputs to the
model.

## Wallet Unit migration cutover

A fresh destination enters `MigrationPending` using authenticated portability
import evidence. Its reservation has no state to resume. The ordinary
lifecycle transition and storage paths cannot activate that destination.
The migration binding commits the ordered source and destination Wallet
Unit identifiers and the attempt nonce. The reservation, source withdrawal,
and destination activation must reference that same binding and authority.

The Wallet Store compares both observed lifecycle revisions and commits
the source's `WithdrawalPending` state, the destination's `Active` state,
and both evidence records in one SQLite transaction. A lost response
can be recovered by retrying the exact committed pair while those records
are current. Once cutover commits, the source can only continue retirement
or remain closed to regulated work.

The model checks one authoritative store and models competing lifecycle
writes, crashes during each buffered write, and a retry after commit.
It checks mutually exclusive lifecycle admission for issuance, presentation,
wallet-key signing, and attestation renewal. The negative controls expose
a partial commit, allow ordinary destination activation, omit the revision
check, or omit evidence binding. SQLite tests terminate a child process
before or after commit, reopen the database, and inject failures at every
row in the transaction. They also cover competing cutovers at one source
revision.

Operation admission must read current state from the same authoritative
store. The proof takes provider authentication and freshness of the
cutover evidence as inputs. An offline copy or a capability issued before
cutover requires separate fencing at the operation's execution boundary.

```sh
(
  cd docs/formal-methods
  java -jar "${TLC_JAR:?set the full path to tla2tools.jar}" -workers 2 \
    -metadir ../../target/tlc-migration MigrationCutover.tla
)
cargo test --locked -p reallyme-wallet-lifecycle migration_cutover
```

Run the SQLite regressions from the VaultWallet workspace with the paired
Wallet branch available at its sibling dependency path.

```sh
cargo test --locked -p reallyme-wallet-store --test migration_cutover_tests
```

## Further proof obligations

1. Fence stale replicas and in-flight signing or presentation capabilities
   across a migration cutover.
2. Check audit-chain linkage and authorization-to-audit ordering. Detecting
   truncation requires a trusted checkpoint outside the chain.

[kani]: https://model-checking.github.io/kani/
[tlc]: https://docs.tlapl.us/using:tlc:start
[tlc-release]: https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4
