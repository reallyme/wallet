// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit composed-executor boundary for approved credential issuance.

use reallyme_wallet_proto_codec::ProtoResult;
use zeroize::Zeroizing;

/// Host-installed capability for the standalone offer-acceptance contract.
///
/// Implementations use the bounded `credential_offer` codecs and the configured
/// authenticated Wallet Unit, principal, holder approval and protocol providers.
/// Decoded offers and SDK-supplied bytes cannot establish those authorities.
/// Refuse missing capabilities before issuer I/O, with a typed Wallet error.
///
/// Bind the attempt key to the complete launch and configured Wallet Unit
/// durably before external effects. Preserve ambiguous attempts for reconciled
/// recovery; neither a retry nor a timeout grants approval to resend. Recheck
/// authority at the atomic issuance commit. Terminal success requires the
/// verified full record, stored-state flow and replay identity to commit
/// together, followed by exact readback from the selected inventory. Replaying
/// an outcome must also respect current Wallet lifecycle and caller authority.
///
/// The initial profile accepts one authorization-code SD-JWT VC credential.
/// Deferred HTTP responses remain internal, subject to issuer pacing and a
/// durable cumulative budget. Use `reallyme_wallet_flows::deferred_issuance::DurableDeferredIssuance`
/// to resume the authenticated pending session and reserve or reconcile polls.
/// No pending SDK result is defined. This separate port leaves existing
/// exhaustive Wallet operation enums source-compatible.
pub trait WalletCredentialOfferExecutor {
    /// Execute one standalone version-1 offer request and return its terminal
    /// Protobuf outcome. Framing failures remain codec errors; expected policy,
    /// cancellation, unsupported-profile and provider failures use the envelope.
    fn execute_accept_credential_offer_v1(
        &mut self,
        request_bytes: &[u8],
    ) -> ProtoResult<Zeroizing<Vec<u8>>>;
}
