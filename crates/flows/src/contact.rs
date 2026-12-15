// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared contact delivery framing and validation.

#[path = "fragment_contact.rs"]
mod fragment;
#[path = "contact_model.rs"]
mod model;
#[path = "reassemble_contact.rs"]
mod reassemble;
#[path = "validate_contact.rs"]
mod validate;
#[path = "validate_contact_kind.rs"]
mod validate_kind;

pub use fragment::fragment_contact_message;
pub use model::{
    ContactFrame, ContactLimits, ContactMessage, ContactMessageParts, ContactPayloadKind,
    ContactProtocolVersion, CONTACT_OTHER_KIND_MAX_BYTES, CONTACT_SESSION_ID_LEN,
    CONTACT_TRANSCRIPT_HASH_LEN,
};
pub use reassemble::reassemble_contact_frames;
pub use validate::validate_contact_message;
