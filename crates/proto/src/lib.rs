// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated Wallet protobuf message contract.
//!
//! This crate is deliberately message-only. Validation, domain conversion,
//! bounded protobuf decoding, and ProtoJSON live in
//! `reallyme-wallet-proto-codec` so generated contracts remain portable across
//! runtime lanes and language bindings.

/// Generated protobuf boundary.
pub mod generated;

/// Wipe-owning representations used by generated Wallet bytes and text fields.
#[cfg(feature = "generated")]
pub use reallyme_codec_proto::guarded::{SecretBytes, SecretString};
