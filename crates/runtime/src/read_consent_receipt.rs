// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Inspect or verify a receipt through the configured Wallet Unit's store.

use reallyme_wallet_lifecycle::{ensure_wallet_operation_allowed, WalletOperation};
use reallyme_wallet_proto_codec::{
    policy_records::{
        decode_get_consent_receipt_request, decode_verify_consent_receipt_request,
        encode_consent_receipt, encode_get_consent_receipt_response,
        encode_verify_consent_receipt_response,
    },
    ProtoResult,
};
use reallyme_wallet_storage::{
    ConsentReceiptReadErrorReason as Reason, ConsentReceiptReadResult,
    WalletConsentReceiptReadStore, WalletConsentReceiptReadTransaction,
};
use reallyme_wallet_types::{
    ConsentCapture, ConsentReceipt, ConsentReceiptLookup, NonEmptyIdentifier,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Read one authenticated and request-bound historical receipt.
///
/// The SDK host supplies its configured Wallet Unit and current principal's
/// protected receipt store. The command can only select request coordinates.
/// Inspection does not refresh entitlement or reconstruct captured authority.
pub fn execute_get_consent_receipt_v1(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletConsentReceiptReadStore,
    request: &[u8],
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let Ok(lookup) = decode_get_consent_receipt_request(request) else {
        return encode_get_consent_receipt_response(Err(Reason::InvalidRequest.into()));
    };
    let result = with_authorized_receipt(wallet, store, &lookup, |receipt| {
        // Keep encoded private receipt bytes inside the snapshot until its
        // authority fence has accepted release.
        encode_get_consent_receipt_response(Ok(receipt)).map_err(|_| Reason::Unavailable.into())
    });
    match result {
        Ok(response) => Ok(response),
        Err(error) => encode_get_consent_receipt_response(Err(error.reason.into())),
    }
}

/// Verify a submitted receipt against the configured Wallet Unit's evidence.
/// The store fences the result with current read authority. Only the typed
/// outcome leaves the read boundary, and a match grants no disclosure rights.
pub fn execute_verify_consent_receipt_v1(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletConsentReceiptReadStore,
    request: &[u8],
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let Ok((lookup, candidate)) = decode_verify_consent_receipt_request(request) else {
        return encode_verify_consent_receipt_response(Err(Reason::InvalidRequest.into()));
    };
    let Ok(candidate_bytes) = encode_consent_receipt(&candidate) else {
        return encode_verify_consent_receipt_response(Err(Reason::InvalidRequest.into()));
    };
    let result = with_authorized_receipt(wallet, store, &lookup, |receipt| {
        if !capture_binds_to_request(&candidate.capture, &lookup) {
            return Err(Reason::BindingMismatch.into());
        }
        // Compare the full canonical evidence, including optional policy and
        // reader context. Timing of the byte comparison reveals no shared prefix.
        let stored_bytes = encode_consent_receipt(receipt).map_err(|_| Reason::Unavailable)?;
        Ok(bool::from(stored_bytes.as_slice().ct_eq(&candidate_bytes)))
    });
    encode_verify_consent_receipt_response(result.map_err(|error| error.reason.into()))
}

fn with_authorized_receipt<T>(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletConsentReceiptReadStore,
    lookup: &ConsentReceiptLookup,
    use_receipt: impl FnOnce(&ConsentReceipt) -> ConsentReceiptReadResult<T>,
) -> ConsentReceiptReadResult<T> {
    store.transact_receipt_read(wallet, lookup, |transaction| {
        let lifecycle = transaction.wallet_lifecycle()?;
        if lifecycle.wallet_instance_id() != wallet {
            return Err(Reason::BindingMismatch.into());
        }
        // Receipt contents are private Wallet records. A host may retain an
        // audit trail for a retired unit without exposing these contents.
        ensure_wallet_operation_allowed(&lifecycle, WalletOperation::ReadWalletRecords)
            .map_err(|_| Reason::Denied)?;
        transaction.authorize_receipt_read()?;
        // Absence and binding failures also reveal the result of a protected
        // lookup. Pass them through the same release fence as a match.
        Ok(read_bound_receipt(transaction, wallet, lookup, use_receipt))
    })?
}

fn read_bound_receipt<T>(
    transaction: &mut dyn WalletConsentReceiptReadTransaction,
    wallet: &NonEmptyIdentifier,
    lookup: &ConsentReceiptLookup,
    use_receipt: impl FnOnce(&ConsentReceipt) -> ConsentReceiptReadResult<T>,
) -> ConsentReceiptReadResult<T> {
    let row = transaction.read_receipt()?.ok_or(Reason::NotFound)?;
    if &row.wallet_instance_id != wallet
        || row.claim_namespace != lookup.claim_namespace
        || !capture_binds_to_request(&row.receipt.capture, lookup)
    {
        return Err(Reason::BindingMismatch.into());
    }
    use_receipt(&row.receipt)
}

fn capture_binds_to_request(capture: &ConsentCapture, lookup: &ConsentReceiptLookup) -> bool {
    capture.relying_party_id == lookup.relying_party_id
        && capture.request_nonce == lookup.request_nonce
        && bool::from(capture.request_digest.ct_eq(&lookup.request_digest))
}

#[cfg(test)]
#[path = "read_consent_receipt_tests.rs"]
mod tests;
