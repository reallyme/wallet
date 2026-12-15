// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Atomic attempt transitions for standalone credential offer execution.

use reallyme_wallet_proto_codec::convert::OpenId4VciIssuanceCommit;
use reallyme_wallet_types::RecordRevision;

use crate::{
    CredentialInventoryStore, FlowSnapshotStore, OperationIdempotencyKey, OperationRequestDigest,
    StorageResult,
};

/// Immutable wallet-scoped key and authorized launch fingerprint.
pub struct CredentialOfferAttempt {
    /// The caller's key qualified by the configured Wallet Unit.
    pub key: OperationIdempotencyKey,
    /// The canonical launch, Wallet Unit, principal and holder binding.
    pub fingerprint: OperationRequestDigest,
}

/// Durable state of an attempt, scoped to the exact launch fingerprint.
pub enum CredentialOfferAttemptState {
    /// Discovery and user interaction may run, but issuer effects are forbidden.
    AwaitingDecision,
    /// The authenticated user declined before any issuer effect was reserved.
    Rejected,
    /// The sole dispatch reservation was consumed. Recover using this offer digest.
    Reserved(OperationRequestDigest),
    /// The verified issuance aggregate committed together with its replay identity.
    Committed(Box<CommittedCredentialOffer>),
}

/// Protected issuance receipt with the versions produced by the same transaction.
pub struct CommittedCredentialOffer {
    /// The original authorized launch and caller fingerprint committed with the aggregate.
    pub launch_fingerprint: OperationRequestDigest,
    /// Exact original validated commit, including the full encrypted credential.
    pub aggregate: OpenId4VciIssuanceCommit,
    /// Revision produced by the original inventory insertion.
    pub credential_revision: RecordRevision,
    /// Revision produced by the original stored-stage flow insertion.
    pub flow_revision: RecordRevision,
}

/// Protected attempt journal and inventory within one configured Wallet Unit.
/// Implementations authenticate and bound all reads, keep a stable replay index
/// across restarts, and reject rollback of either the index or the inventory.
/// Check the attempt fingerprint in every transition. Reusing the key for a
/// different fingerprint always fails with `IdempotencyConflict`.
pub trait CredentialOfferStore: CredentialInventoryStore + FlowSnapshotStore {
    /// Load the exact attempt state, creating the awaiting state atomically if absent.
    fn begin_credential_offer(
        &mut self,
        attempt: &CredentialOfferAttempt,
    ) -> StorageResult<CredentialOfferAttemptState>;

    /// Record rejection only while awaiting a decision. A reservation cannot be erased.
    fn reject_credential_offer(&mut self, attempt: &CredentialOfferAttempt) -> StorageResult<()>;

    /// Exclusively transition from awaiting a decision to reserved.
    /// An existing reservation always fails, even with the same offer digest.
    /// The first caller may dispatch only after this transition is durable.
    fn reserve_credential_offer_dispatch(
        &mut self,
        attempt: &CredentialOfferAttempt,
        resolved_offer: &OperationRequestDigest,
    ) -> StorageResult<()>;

    /// Atomically commit the verified record, stored flow, optional notification
    /// outbox, and replay identity with the original revisions. Require the
    /// exact outstanding reservation and call `check_authority` immediately
    /// before committing. A failed check aborts all writes and preserves the
    /// reservation for recovery. Agreement with a previous exact commit is
    /// idempotent. Conflicts must never overwrite or weaken the reservation.
    fn commit_credential_offer(
        &mut self,
        attempt: &CredentialOfferAttempt,
        resolved_offer: &OperationRequestDigest,
        aggregate: &OpenId4VciIssuanceCommit,
        check_authority: &mut dyn FnMut() -> StorageResult<()>,
    ) -> StorageResult<CommittedCredentialOffer>;
}
