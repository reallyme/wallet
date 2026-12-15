// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify and minimize a completed standalone OpenID4VCI offer.

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as vci;
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_openid4vci_wallet::CredentialOfferGrantType;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    convert::{
        build_openid4vci_issuance_commit, credential_reuse_policy_to_proto,
        issuer_metadata_profile_to_proto, issuer_nonce_binding_to_proto, OpenId4VciIssuanceCommit,
    },
    credential_offer::encode_stored_issuance_snapshot,
};
use reallyme_wallet_storage::{OperationIdempotencyKey, OperationRequestDigest};
use reallyme_wallet_types::{
    CredentialFormat, FlowKind, FlowSnapshot, FlowSnapshotId, FlowStateSchemaVersion, KeyHandleId,
    NonEmptyIdentifier, OpenId4VciNotificationDeliveryState, OpenId4VciNotificationEndpoint,
    OpenId4VciNotificationOutboxEntry, SignedCredentialIssuer, UnixTimestamp,
};

use crate::{
    import_openid4vci_issued_credential, seal_issuance_checkpoint::resolved_offer_digest,
    FlowError, FlowErrorReason, FlowResult, IssuedCredentialVerifier, OpenId4VciIssuanceSession,
};

pub use crate::issue::{decide_openid4vci_consent, IssuanceConsentOutcome};

/// The standalone operation admits one authorization-code SD-JWT VC configuration.
#[must_use]
pub fn supports_standalone_offer(session: &OpenId4VciIssuanceSession) -> bool {
    let [configuration] = session.credential_configuration_ids() else {
        return false;
    };
    session.grant_type() == CredentialOfferGrantType::AuthorizationCode
        && session
            .issuer_metadata
            .credential_configurations_supported
            .get(configuration)
            .is_some_and(|metadata| metadata.format == openid4vci_types::CredentialFormat::SdJwtVc)
}

/// Bind the resolved launch, metadata, route, and profile across restarts.
pub fn standalone_offer_digest(
    session: &OpenId4VciIssuanceSession,
) -> FlowResult<OperationRequestDigest> {
    resolved_offer_digest(session).map(OperationRequestDigest::new)
}

/// Verify the received credential and build the only aggregate the store may commit.
pub fn complete_standalone_offer(
    session: OpenId4VciIssuanceSession,
    expected_offer: &OperationRequestDigest,
    holder: &KeyHandleId,
    attempt: &OperationIdempotencyKey,
    verified_at: UnixTimestamp,
    verifier: &dyn IssuedCredentialVerifier,
) -> FlowResult<OpenId4VciIssuanceCommit> {
    if !supports_standalone_offer(&session)
        || standalone_offer_digest(&session)? != *expected_offer
        || session.credential_binding_key_handle_ids() != core::slice::from_ref(holder)
    {
        return Err(invalid_receipt());
    }
    let (stored, record) = import_openid4vci_issued_credential(session, verified_at, verifier)?;
    if record.format != CredentialFormat::SdJwtVc {
        return Err(invalid_receipt());
    }
    let token_handle = stored
        .access_token_binding_handle()
        .ok_or_else(invalid_receipt)?;
    let outbox = notification(&stored, token_handle, verified_at)?;
    let configuration = stored
        .requested_credential_configuration_id()
        .ok_or_else(invalid_receipt)?;
    let reuse_policy = stored
        .credential_reuse_policies()
        .iter()
        .find(|policy| policy.credential_configuration_id().as_str() == configuration)
        .ok_or_else(invalid_receipt)?;
    // Retain only the issued record's inventory link and notification context.
    // Authorization grants, proofs and credential bytes stay out of the stored flow.
    let mut snapshot = pb::OpenId4VciIssuanceSnapshot::default()
        .with_stage(pb::OpenId4VciIssuanceStage::CredentialStored)
        .with_credential_offer(
            vci::CredentialOffer::default()
                .with_credential_issuer(stored.credential_issuer())
                .with_credential_configuration_ids(vec![configuration.into()]),
        )
        .with_credential_record_ids(vec![record.id.as_str().into()])
        .with_credential_binding_key_handle_ids(vec![holder.as_str().into()])
        .with_credential_reuse_policy(credential_reuse_policy_to_proto(reuse_policy))
        .with_issuer_metadata_profile(issuer_metadata_profile_to_proto(
            stored.issuer_metadata_profile(),
        ))
        .with_access_token_binding_handle(token_handle.as_str());
    snapshot.issuer_nonce_binding = stored
        .issuer_nonce_binding()
        .map(issuer_nonce_binding_to_proto)
        .into();
    if let Some(entry) = &outbox {
        snapshot.notification_id = entry.notification_id.as_str().into();
        snapshot.notification_endpoint = entry.notification_endpoint.as_str().into();
    }
    let mut encoded = encode_stored_issuance_snapshot(&snapshot).map_err(|_| invalid_receipt())?;
    let id = FlowSnapshotId::new(bytes_to_base64url(attempt.as_bytes()))
        .map_err(|_| invalid_receipt())?;
    build_openid4vci_issuance_commit(
        *attempt.as_bytes(),
        vec![record],
        FlowSnapshot {
            id,
            kind: FlowKind::Issuance,
            state: core::mem::take(&mut *encoded),
            state_schema_version: FlowStateSchemaVersion::V1,
            updated_at: verified_at,
        },
        outbox,
    )
    .map_err(|_| invalid_receipt())
}

fn notification(
    session: &OpenId4VciIssuanceSession,
    token_handle: &NonEmptyIdentifier,
    now: UnixTimestamp,
) -> FlowResult<Option<OpenId4VciNotificationOutboxEntry>> {
    let Some(id) = session
        .credential_response()
        .and_then(|response| response.notification_id.as_deref())
    else {
        return Ok(None);
    };
    let issuer = SignedCredentialIssuer::new(session.credential_issuer().to_owned())
        .map_err(|_| invalid_receipt())?;
    let endpoint = session
        .issuer_metadata
        .notification_endpoint
        .as_ref()
        .ok_or_else(invalid_receipt)?;
    Ok(Some(OpenId4VciNotificationOutboxEntry {
        notification_id: NonEmptyIdentifier::try_from(id).map_err(|_| invalid_receipt())?,
        notification_endpoint: OpenId4VciNotificationEndpoint::new(
            endpoint.clone(),
            issuer.as_str(),
        )
        .map_err(|_| invalid_receipt())?,
        credential_issuer: issuer,
        access_token_binding_handle: token_handle.clone(),
        delivery_state: OpenId4VciNotificationDeliveryState::Pending,
        delivery_attempts: 0,
        updated_at: now,
    }))
}

fn invalid_receipt() -> FlowError {
    FlowError::new(FlowErrorReason::InvalidCredentialReceipt)
}
