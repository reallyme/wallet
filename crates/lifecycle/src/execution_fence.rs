// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Live lifecycle authority for irreversible signing and presentation effects.

use crypto_sha2_256::{digest, SHA2_256_DIGEST_LENGTH};
use reallyme_wallet_types::NonEmptyIdentifier;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const INPUT_DOMAIN: &[u8] = b"reallyme.wallet/execution-input/v1";
const MAX_INPUT_PARTS: usize = 8;

/// Errors at the authoritative execution boundary.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("wallet execution refused: {reason}")]
pub struct WalletExecutionError {
    /// Fixed reason code.
    pub reason: WalletExecutionErrorReason,
}

impl WalletExecutionError {
    /// Construct an error without exposing operation metadata.
    #[must_use]
    pub const fn new(reason: WalletExecutionErrorReason) -> Self {
        Self { reason }
    }
}

/// Closed execution failure reasons.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum WalletExecutionErrorReason {
    /// The requested operation or its exact input differs from the authorization.
    #[error("invalid_binding")]
    InvalidBinding,
    /// The unit is no longer active at the authorized generation.
    #[error("stale_authority")]
    StaleAuthority,
    /// The same operation already holds, or used, its one execution reservation.
    #[error("replay")]
    Replay,
    /// The authoritative store could not give a durable decision.
    #[error("unavailable")]
    Unavailable,
}

/// The closed effect kinds governed by the migration fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Zeroize)]
pub enum WalletExecutionKind {
    /// Use an enrolled Wallet key.
    Signing,
    /// Dispatch the authorized presentation to the verifier.
    Presentation,
}

impl WalletExecutionKind {
    /// Stable discriminator used in the durable reservation binding.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Signing => 1,
            Self::Presentation => 2,
        }
    }

    /// Lifecycle permission required at reservation.
    #[must_use]
    pub const fn lifecycle_operation(self) -> crate::WalletOperation {
        match self {
            Self::Signing => crate::WalletOperation::SignWithWalletKey,
            Self::Presentation => crate::WalletOperation::PresentCredential,
        }
    }
}

/// Authority-issued generation of one exact protected Wallet lifecycle head.
#[derive(Clone, Copy, PartialEq, Eq, Zeroize)]
pub struct WalletExecutionGeneration([u8; 32]);

impl WalletExecutionGeneration {
    /// Wrap the authority's canonical head identifier.
    pub fn new(head: [u8; 32]) -> Result<Self, WalletExecutionError> {
        if head == [0; 32] {
            return Err(invalid_binding());
        }
        Ok(Self(head))
    }

    /// Borrow the exact opaque head identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A Wallet approval tied to an exact generation, operation identity and effect input.
///
/// Creating this value does not reserve execution. The authoritative fence checks it at use.
#[derive(PartialEq, Eq, ZeroizeOnDrop)]
pub struct WalletExecutionAuthorization {
    wallet: NonEmptyIdentifier,
    generation: WalletExecutionGeneration,
    kind: WalletExecutionKind,
    operation_id: [u8; 32],
    input_commitment: [u8; 32],
}

impl WalletExecutionAuthorization {
    /// Bind an approval before execution. Use a unique operation identifier for each approval.
    pub fn new(
        wallet: NonEmptyIdentifier,
        generation: WalletExecutionGeneration,
        kind: WalletExecutionKind,
        operation_id: [u8; 32],
        input_commitment: [u8; 32],
    ) -> Result<Self, WalletExecutionError> {
        if operation_id == [0; 32] || input_commitment == [0; 32] {
            return Err(invalid_binding());
        }
        Ok(Self {
            wallet,
            generation,
            kind,
            operation_id,
            input_commitment,
        })
    }

    /// Wallet identity authorized for this effect.
    #[must_use]
    pub const fn wallet(&self) -> &NonEmptyIdentifier {
        &self.wallet
    }

    /// Exact lifecycle generation observed at approval.
    #[must_use]
    pub const fn generation(&self) -> WalletExecutionGeneration {
        self.generation
    }

    /// Typed operation authorized for execution.
    #[must_use]
    pub const fn kind(&self) -> WalletExecutionKind {
        self.kind
    }

    /// Stable identity that can acquire the reservation only once.
    #[must_use]
    pub const fn operation_id(&self) -> &[u8; 32] {
        &self.operation_id
    }

    /// Commitment to the exact effect input.
    #[must_use]
    pub const fn input_commitment(&self) -> &[u8; 32] {
        &self.input_commitment
    }

    /// Reject substituting the Wallet Unit, effect kind, or exact effect input.
    pub fn require_input(
        &self,
        wallet: &NonEmptyIdentifier,
        kind: WalletExecutionKind,
        input_commitment: &[u8; 32],
    ) -> Result<(), WalletExecutionError> {
        if &self.wallet != wallet || self.kind != kind || &self.input_commitment != input_commitment
        {
            return Err(invalid_binding());
        }
        Ok(())
    }
}

/// Commit an ordered list of input parts without retaining a second copy of the plaintext.
///
/// The inner digest for each part is fixed width. The operation kind defines the meaning and
/// order of parts at the signing or dispatch boundary.
pub fn wallet_execution_input_commitment(
    parts: &[&[u8]],
) -> Result<[u8; 32], WalletExecutionError> {
    if parts.is_empty() || parts.len() > MAX_INPUT_PARTS {
        return Err(invalid_binding());
    }
    let capacity = SHA2_256_DIGEST_LENGTH
        .checked_mul(parts.len())
        .and_then(|size| size.checked_add(INPUT_DOMAIN.len()))
        .ok_or_else(invalid_binding)?;
    let mut transcript = Zeroizing::new(Vec::new());
    transcript
        .try_reserve_exact(capacity)
        .map_err(|_| invalid_binding())?;
    transcript.extend_from_slice(INPUT_DOMAIN);
    for part in parts {
        transcript.extend_from_slice(digest(part).as_bytes());
    }
    Ok(digest(&transcript).into_bytes())
}

/// The online authority that serializes effect reservations with lifecycle retirement.
pub trait WalletExecutionFence {
    /// Read the current active generation directly from the authority at approval time.
    fn execution_generation(
        &self,
        wallet: &NonEmptyIdentifier,
        kind: WalletExecutionKind,
    ) -> Result<WalletExecutionGeneration, WalletExecutionError>;

    /// Durably record this exact authorization before allowing irreversible work.
    ///
    /// Atomically check the live generation and state, and refuse all repeats. An unresolved
    /// reservation prevents retirement even if the execution process exits.
    fn reserve_execution(
        &self,
        authorization: &WalletExecutionAuthorization,
    ) -> Result<(), WalletExecutionError>;

    /// Finish an exact reservation after authoritative confirmation that the effect is terminal.
    ///
    /// Only the effect owner may call this after completion or a definitive failure. After an
    /// ambiguous outcome it may call this only once it has reconciled that exact operation.
    /// An exact retry can finish again without granting execution authority.
    fn finish_execution(
        &self,
        authorization: &WalletExecutionAuthorization,
    ) -> Result<(), WalletExecutionError>;
}

const fn invalid_binding() -> WalletExecutionError {
    WalletExecutionError::new(WalletExecutionErrorReason::InvalidBinding)
}
