// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict Wallet protobuf and ProtoJSON codecs.
//!
//! Generated messages intentionally live in `reallyme-wallet-proto`. This crate
//! owns every operation that interprets protobuf bytes, ProtoJSON, enums, or
//! generated message fields as validated Wallet domain data.

#[cfg(not(any(feature = "native", feature = "wasm")))]
compile_error!(
    "reallyme-wallet-proto-codec requires either the `native` or `wasm` runtime feature"
);

/// Validated generated-message/domain conversions.
pub mod convert;
/// Bounded framing for standalone credential inventory pages and cursors.
pub mod credential_inventory_list;
/// Separate offer-acceptance framing without extending existing operation unions.
pub mod credential_offer;
mod credential_offer_failure;
/// Canonical checkpoints for an installation-local credential refresh.
pub mod credential_refresh;
/// Canonical checkpoints for an independently authorized credential renewal.
pub mod credential_renewal;
mod credential_successor_binding;
/// Decode protobuf bytes into validated domain values.
pub mod decode;
pub mod deferred_issuance_checkpoint;
/// Encode validated domain values into bounded protobuf bytes.
pub mod encode;
mod error;
mod key_storage;
mod key_storage_hardware;
mod limits;
mod native_credential_successor;
/// Canonical persisted operation outcomes and consumed presentation claims.
pub mod operation_replay;
/// Canonical inner framing for a portable Wallet DID assertion key.
pub mod portable_did_assertion_key;
/// Bounded native framing for an authorized portable DID assertion key import.
pub mod portable_did_assertion_key_import;
/// Canonical protected custody intent for a portable DID assertion key import.
pub mod portable_did_assertion_key_import_intent;
#[cfg(feature = "zk")]
pub mod prepared_private_token;
mod presentation_copy_credential;
pub mod presentation_invocation;
mod proto_json;
/// Bounded native framing for refresh through an authenticated opened Wallet.
pub mod refresh_credential;
/// Bounded native framing for renewal through an authenticated opened Wallet.
pub mod renew_credential;
/// Bounded provider framing for Wallet Instance Attestation revocation.
pub mod wallet_attestation_revocation;
/// Bounded framing for the current Wallet consent-grant operations.
pub mod wallet_consent_grant;
mod wallet_error_envelope;
/// Bounded framing for the local Wallet notification inbox.
pub mod wallet_notification;
pub mod wallet_rights;
#[cfg(feature = "zk")]
pub mod zk_artifact;

pub use error::{
    map_proto_detail_reason, map_proto_error_reason, proto_error_to_proto, ProtoError,
    ProtoErrorReason, ProtoResult,
};
pub use key_storage::{
    validate_did_storage_record, validate_hardware_key_binding_record,
    validate_portable_key_storage_record,
};
pub use limits::{
    MAX_WALLET_PROTO_ELEMENT_MEMORY_BYTES, MAX_WALLET_PROTO_JSON_BYTES,
    MAX_WALLET_PROTO_JSON_NESTING_DEPTH, MAX_WALLET_PROTO_MESSAGE_BYTES,
    MAX_WALLET_PROTO_RECURSION_DEPTH, MAX_WALLET_PROVIDER_PROTO_MESSAGE_BYTES,
    WALLET_PROTO_UNKNOWN_FIELD_LIMIT,
};
pub use presentation_copy_credential::{
    presentation_copy_credential_commitment, validate_presentation_copy_credential,
};
pub use proto_json::{wallet_proto_from_json, wallet_proto_to_json, WalletProtoJson};

/// Canonical persistence codecs for reuse, receipts, history and execution guards.
pub mod policy_records;

/// Bounded framing for authenticated Wallet open commands.
pub mod wallet_android_key_attestation;
pub mod wallet_open;
/// Bounded framing for close, lock, and unlock of a redeemed Wallet session.
pub mod wallet_session;
