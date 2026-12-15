// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Release a prepared artifact to the Wallet's authorized local record provider.

use reallyme_openid4vp_wallet::VerifiedWalletRequest;
use reallyme_wallet_consent::{AuthorizedDisclosure, ConsentCaptureStore};
use reallyme_wallet_lifecycle::WalletExecutionKind;
use reallyme_wallet_proto_codec::presentation_invocation::PresentationSelection;
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use zeroize::ZeroizeOnDrop;

use super::{refused, PresentationExecutionResult, PresentationInvocation};
use crate::{advance::authorize_response_at_scope, state::PresentationStep, PresentationState};

/// Live Wallet approval of the exact request, selected records, and disclosure.
pub struct PresentationRecordApproval<'a> {
    wallet: &'a NonEmptyIdentifier,
    request: &'a VerifiedWalletRequest,
    selections: &'a [PresentationSelection],
    disclosure: &'a AuthorizedDisclosure,
    valid_until: UnixTimestamp,
}

impl PresentationRecordApproval<'_> {
    /// Wallet Unit whose inventory was matched and whose holder approved.
    pub const fn wallet(&self) -> &NonEmptyIdentifier {
        self.wallet
    }

    /// Authenticated verifier request covered by this approval.
    pub const fn request(&self) -> &VerifiedWalletRequest {
        self.request
    }

    /// Exact selected Wallet records, in their approved order.
    pub const fn selections(&self) -> &[PresentationSelection] {
        self.selections
    }

    /// Exact disclosure authorized by Wallet for the approved request.
    pub const fn disclosure(&self) -> &AuthorizedDisclosure {
        self.disclosure
    }

    /// Exclusive deadline for the artifact's custody and disclosure authorization.
    pub const fn valid_until(&self) -> UnixTimestamp {
        self.valid_until
    }
}

/// Trusted Wallet integration for locally rendering a record for an authenticated caller.
pub trait PresentationRecordAuthority {
    /// Bounded record returned to the authenticated caller.
    type Record: ZeroizeOnDrop;

    /// Authorize the current caller to receive the exact consent-scoped artifact.
    ///
    /// Check current holder authority and the caller's permission to receive
    /// this record. A verifier request and its approval alone do not authorize
    /// access by the application. Return the exclusive deadline for this access.
    fn authorize_record(
        &self,
        approval: &PresentationRecordApproval<'_>,
        now: UnixTimestamp,
    ) -> PresentationExecutionResult<UnixTimestamp>;

    /// Render the actual artifact from the original Wallet inventory and approved scope.
    ///
    /// Use keys and credential material from the approved Wallet Unit. Bind the
    /// artifact to the authenticated verifier request and the supplied deadline.
    fn build_record(
        &self,
        approval: &PresentationRecordApproval<'_>,
    ) -> PresentationExecutionResult<Self::Record>;
}

impl PresentationInvocation<'_> {
    /// Consume the holder's decision and return a locally authorized presentation record.
    ///
    /// The Wallet claims the consent nonce and enforces the original generation
    /// before rendering. No OpenID transport response or dispatch reservation is
    /// created. The provider must authenticate the record recipient separately
    /// from the relying party's authority to request evidence.
    pub fn approve_for_record<R: PresentationRecordAuthority>(
        self,
        decision: &[u8],
        consent_store: &mut dyn ConsentCaptureStore,
        records: &R,
    ) -> PresentationExecutionResult<R::Record> {
        let captured = self.capture_approval(decision, consent_store)?;
        let PresentationState(PresentationStep::ResponseReady { authorization }, Some(generation)) =
            authorize_response_at_scope(
                captured.state,
                captured.verified_request,
                captured.scope,
                captured.clock,
            )?
        else {
            return Err(refused());
        };
        let check_generation = || {
            let live = captured
                .journal
                .execution_generation(&generation.wallet, WalletExecutionKind::Presentation)
                .map_err(|_| refused())?;
            if live != generation.generation {
                return Err(refused());
            }
            Ok(())
        };
        check_generation()?;
        let mut approval = PresentationRecordApproval {
            wallet: &captured.wallet,
            request: captured.verified_request,
            selections: captured.input.selections(),
            disclosure: &authorization,
            valid_until: authorization.valid_until(),
        };
        let before = captured.clock.now();
        let authorized_until = records.authorize_record(&approval, before)?;
        approval.valid_until = approval.valid_until.min(authorized_until);
        if before < authorization.record().captured_at || before >= approval.valid_until {
            return Err(refused());
        }
        let record = records.build_record(&approval)?;
        let after = captured.clock.now();
        if after < before
            || after >= approval.valid_until
            || records.authorize_record(&approval, after)? < approval.valid_until
        {
            return Err(refused());
        }
        check_generation()?;
        Ok(record)
    }
}
