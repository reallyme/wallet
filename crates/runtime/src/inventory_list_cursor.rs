// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated keyset continuation for a specific Wallet inventory query.

use core::num::NonZeroU16;

use crypto_aes256_gcm_siv::{
    decrypt_zeroizing, encrypt, Aes256GcmSivKey, Aes256GcmSivNonce, CiphertextWithTag,
    DecryptRequest, EncryptRequest, AES_256_GCM_SIV_KEY_LENGTH, AES_256_GCM_SIV_NONCE_LENGTH,
};
use crypto_core::RngOutputKind;
use crypto_csprng::SecureRandom;
use reallyme_wallet_proto::{generated::proto::reallyme::wallet::v1 as pb, SecretBytes};
use reallyme_wallet_proto_codec::{
    convert::credential_format_to_proto,
    credential_inventory_list::{
        credential_inventory_expiry_window_to_proto, decode_inventory_cursor_payload,
        encode_inventory_cursor_payload, encode_inventory_cursor_scope,
    },
};
use reallyme_wallet_types::{
    CredentialFormat, CredentialInventoryExpiryWindow, CredentialRecordId, NonEmptyIdentifier,
    RecordRevision, UnixTimestamp,
};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::list_credential_inventory::{failure, ListResult};
use crate::{
    CredentialInventoryAuthorization, CredentialInventoryListError,
    CredentialInventoryListErrorReason as Reason,
};

const DOMAIN: &[u8] = b"reallyme.wallet.inventory.list.cursor.v1/protobuf\0";
const CURSOR_LIFETIME_SECONDS: i64 = 300;

/// Installation-local encryption key dedicated to inventory continuations.
pub struct CredentialInventoryCursorKey(Aes256GcmSivKey);

impl CredentialInventoryCursorKey {
    /// Install a randomly generated 32-byte key dedicated to this capability.
    pub fn new(
        secret: SecretBox<[u8; AES_256_GCM_SIV_KEY_LENGTH]>,
    ) -> Result<Self, CredentialInventoryListError> {
        if secret.expose_secret().iter().all(|byte| *byte == 0) {
            return Err(failure(Reason::ProviderUnavailable));
        }
        Aes256GcmSivKey::from_slice(secret.expose_secret())
            .map(Self)
            .map_err(|_| failure(Reason::ProviderUnavailable))
    }

    pub(crate) fn open(
        &self,
        scope: &CursorScope<'_>,
        cursor: &[u8],
        now: UnixTimestamp,
    ) -> ListResult<Cursor> {
        let (nonce, ciphertext) = cursor
            .split_first_chunk::<AES_256_GCM_SIV_NONCE_LENGTH>()
            .ok_or_else(invalid)?;
        let nonce = Aes256GcmSivNonce::from_slice(nonce).map_err(|_| invalid())?;
        let ciphertext = CiphertextWithTag::from_vec(ciphertext.to_vec()).map_err(|_| invalid())?;
        let aad = scope.associated_data()?;
        let payload = decrypt_zeroizing(&DecryptRequest {
            key: &self.0,
            nonce,
            aad: &aad,
            ciphertext: &ciphertext,
        })
        .map_err(|_| invalid())?;

        let payload = decode_inventory_cursor_payload(&payload).map_err(|_| invalid())?;
        let window = CursorWindow {
            issued: parse_timestamp(payload.issued_at)?,
            deadline: parse_timestamp(payload.expires_at)?,
        };
        window.require_current(now)?;
        Ok(Cursor {
            window,
            generation: RecordRevision::new(payload.generation),
            after: CredentialRecordId::try_from(payload.after_credential_id.as_str())
                .map_err(|_| invalid())?,
        })
    }

    pub(crate) fn seal(
        &self,
        scope: &CursorScope<'_>,
        window: CursorWindow,
        generation: RecordRevision,
        after: &CredentialRecordId,
        nonce: Aes256GcmSivNonce,
    ) -> ListResult<SecretBytes> {
        let payload = encode_inventory_cursor_payload(&pb::CredentialInventoryCursorPayload {
            issued_at: Some(window.issued.as_seconds()),
            expires_at: Some(window.deadline.as_seconds()),
            generation: generation.value(),
            after_credential_id: after.as_str().into(),
        })
        .map_err(|_| failure(Reason::ProviderUnavailable))?;
        // Encrypt the position and inventory generation so a caller cannot
        // infer activity for other holders from provider revision counters.
        let aad = scope.associated_data()?;
        let ciphertext = encrypt(&EncryptRequest {
            key: &self.0,
            nonce,
            aad: &aad,
            plaintext: &payload,
        })
        .map_err(|_| failure(Reason::ProviderUnavailable))?;
        let mut cursor = concatenate(&[nonce.as_bytes(), ciphertext.as_bytes()])?;
        Ok(core::mem::take(&mut *cursor).into())
    }
}

pub(crate) fn generate_cursor_nonce(rng: &mut dyn SecureRandom) -> ListResult<Aes256GcmSivNonce> {
    let mut bytes = [0; AES_256_GCM_SIV_NONCE_LENGTH];
    rng.fill_secure(&mut bytes, RngOutputKind::AeadNonce12)
        .map_err(|_| failure(Reason::ProviderUnavailable))?;
    Aes256GcmSivNonce::from_slice(&bytes).map_err(|_| failure(Reason::ProviderUnavailable))
}

pub(crate) struct CursorScope<'a> {
    pub(crate) wallet: &'a NonEmptyIdentifier,
    pub(crate) authorization: &'a CredentialInventoryAuthorization,
    pub(crate) limit: NonZeroU16,
    pub(crate) format: Option<CredentialFormat>,
    pub(crate) revoked_only: bool,
    pub(crate) expiry_window: Option<CredentialInventoryExpiryWindow>,
}

impl CursorScope<'_> {
    fn associated_data(&self) -> ListResult<Zeroizing<Vec<u8>>> {
        // Digests keep the authenticated scope bounded independently of the
        // host's identifier lengths. The grant scope binds the live principal.
        let wallet =
            Zeroizing::new(crypto_sha2_256::digest(self.wallet.as_str().as_bytes()).into_bytes());
        let holder = Zeroizing::new(
            crypto_sha2_256::digest(self.authorization.holder.as_str().as_bytes()).into_bytes(),
        );
        let aad = encode_inventory_cursor_scope(&pb::CredentialInventoryCursorScope {
            wallet_instance_sha256: wallet.to_vec().into(),
            holder_key_handle_sha256: holder.to_vec().into(),
            grant_scope: self.authorization.scope.to_vec().into(),
            page_size: u32::from(self.limit.get()),
            format: self
                .format
                .map(|format| credential_format_to_proto(format).into()),
            local_status: self
                .revoked_only
                .then_some(pb::CredentialLifecycleStatus::Revoked.into()),
            expiry_window: self
                .expiry_window
                .map(credential_inventory_expiry_window_to_proto)
                .into(),
        })
        .map_err(|_| failure(Reason::ProviderUnavailable))?;
        concatenate(&[DOMAIN, &aad])
    }
}

pub(crate) struct Cursor {
    pub(crate) window: CursorWindow,
    pub(crate) generation: RecordRevision,
    pub(crate) after: CredentialRecordId,
}

#[derive(Clone, Copy)]
pub(crate) struct CursorWindow {
    issued: UnixTimestamp,
    deadline: UnixTimestamp,
}

impl CursorWindow {
    pub(crate) fn start(issued: UnixTimestamp, authority_until: UnixTimestamp) -> ListResult<Self> {
        let limit = issued
            .as_seconds()
            .checked_add(CURSOR_LIFETIME_SECONDS)
            .ok_or_else(|| failure(Reason::ProviderUnavailable))?
            .min(authority_until.as_seconds());
        let deadline =
            UnixTimestamp::from_seconds(limit).map_err(|_| failure(Reason::ProviderUnavailable))?;
        Ok(Self { issued, deadline })
    }

    pub(crate) fn tighten(self, authority_until: UnixTimestamp) -> Self {
        Self {
            issued: self.issued,
            deadline: self.deadline.min(authority_until),
        }
    }

    pub(crate) fn require_current(self, now: UnixTimestamp) -> ListResult<()> {
        if now < self.issued {
            return Err(failure(Reason::ProviderUnavailable));
        }
        if now >= self.deadline {
            return Err(failure(Reason::CursorExpired));
        }
        Ok(())
    }
}

pub(crate) fn concatenate(parts: &[&[u8]]) -> ListResult<Zeroizing<Vec<u8>>> {
    let len = parts
        .iter()
        .try_fold(0usize, |len, part| len.checked_add(part.len()))
        .ok_or_else(|| failure(Reason::ProviderUnavailable))?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(len)
        .map_err(|_| failure(Reason::ProviderUnavailable))?;
    for part in parts {
        bytes.extend_from_slice(part);
    }
    Ok(bytes)
}

fn parse_timestamp(seconds: Option<i64>) -> ListResult<UnixTimestamp> {
    UnixTimestamp::from_seconds(seconds.ok_or_else(invalid)?).map_err(|_| invalid())
}

fn invalid() -> CredentialInventoryListError {
    failure(Reason::InvalidCursor)
}
