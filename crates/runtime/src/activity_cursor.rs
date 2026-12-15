// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Confidential continuations scoped to an authorized Wallet activity view.

use crypto_aes256_gcm_siv::{
    decrypt_zeroizing, encrypt, Aes256GcmSivKey, Aes256GcmSivNonce, CiphertextWithTag,
    DecryptRequest, EncryptRequest, AES_256_GCM_SIV_KEY_LENGTH, AES_256_GCM_SIV_NONCE_LENGTH,
};
use reallyme_wallet_proto::{generated::proto::reallyme::wallet::v1 as pb, SecretBytes};
use reallyme_wallet_proto_codec::policy_records::activity::{
    decode_wallet_activity_cursor_payload, encode_wallet_activity_cursor_payload,
    encode_wallet_activity_cursor_scope,
};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::inventory_list_cursor::concatenate;
use crate::read_wallet_activity::{error, ActivityResult};
use pb::WalletActivityErrorReason as Reason;

const DOMAIN: &[u8] = b"reallyme.wallet.activity.cursor.v1/protobuf\0";

/// Installation-local encryption key dedicated to Wallet activity cursors.
pub struct WalletActivityCursorKey(Aes256GcmSivKey);

impl WalletActivityCursorKey {
    /// Install independently generated cursor key material for this capability.
    pub fn new(secret: SecretBox<[u8; AES_256_GCM_SIV_KEY_LENGTH]>) -> ActivityResult<Self> {
        if secret.expose_secret().iter().all(|byte| *byte == 0) {
            return Err(error(Reason::ProviderUnavailable));
        }
        Aes256GcmSivKey::from_slice(secret.expose_secret())
            .map(Self)
            .map_err(|_| error(Reason::ProviderUnavailable))
    }

    pub(crate) fn open(
        &self,
        scope: &pb::WalletActivityCursorScope,
        bytes: &[u8],
    ) -> ActivityResult<pb::WalletActivityCursorPayload> {
        let invalid = || error(Reason::InvalidCursor);
        let (nonce, ciphertext) = bytes
            .split_first_chunk::<AES_256_GCM_SIV_NONCE_LENGTH>()
            .ok_or_else(invalid)?;
        let nonce = Aes256GcmSivNonce::from_slice(nonce).map_err(|_| invalid())?;
        let ciphertext = CiphertextWithTag::from_vec(ciphertext.to_vec()).map_err(|_| invalid())?;
        let plaintext = decrypt_zeroizing(&DecryptRequest {
            key: &self.0,
            nonce,
            aad: &associated_data(scope)?,
            ciphertext: &ciphertext,
        })
        .map_err(|_| invalid())?;
        decode_wallet_activity_cursor_payload(&plaintext).map_err(|_| invalid())
    }

    pub(crate) fn seal(
        &self,
        scope: &pb::WalletActivityCursorScope,
        payload: &pb::WalletActivityCursorPayload,
        nonce: Aes256GcmSivNonce,
    ) -> ActivityResult<SecretBytes> {
        let unavailable = || error(Reason::ProviderUnavailable);
        let plaintext =
            encode_wallet_activity_cursor_payload(payload).map_err(|_| unavailable())?;
        let ciphertext = encrypt(&EncryptRequest {
            key: &self.0,
            nonce,
            aad: &associated_data(scope)?,
            plaintext: &plaintext,
        })
        .map_err(|_| unavailable())?;
        let mut bytes =
            concatenate(&[nonce.as_bytes(), ciphertext.as_bytes()]).map_err(|_| unavailable())?;
        Ok(core::mem::take(&mut *bytes).into())
    }
}

fn associated_data(scope: &pb::WalletActivityCursorScope) -> ActivityResult<Zeroizing<Vec<u8>>> {
    let encoded = encode_wallet_activity_cursor_scope(scope)
        .map_err(|_| error(Reason::ProviderUnavailable))?;
    concatenate(&[DOMAIN, &encoded]).map_err(|_| error(Reason::ProviderUnavailable))
}
