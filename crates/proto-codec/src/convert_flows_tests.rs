// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{Message, MessageField};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types as wallet;

use super::validate_flow_state_payload;

fn presentation(snapshot: &pb::OpenId4VpPresentationSnapshot) -> bool {
    validate_flow_state_payload(wallet::FlowKind::Presentation, &snapshot.encode_to_vec()).is_ok()
}

fn with_request() -> pb::OpenId4VpPresentationSnapshot {
    let mut snapshot = pb::OpenId4VpPresentationSnapshot::default();
    snapshot.authorization_request = MessageField::some(Default::default());
    snapshot
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn presentation_snapshot_requires_stages_in_order() {
    let received = with_request();
    assert!(presentation(&received));

    let mut selected = with_request();
    selected.selected_query_id = "pid".to_owned().into();
    selected.credential_record_ids = vec!["credential-1".into()].into();
    assert!(presentation(&selected));

    let mut consent_without_request = pb::OpenId4VpPresentationSnapshot::default();
    consent_without_request.consent = MessageField::some(Default::default());
    assert!(!presentation(&consent_without_request));

    let mut half_selected = with_request();
    half_selected.selected_query_id = "pid".to_owned().into();
    assert!(!presentation(&half_selected));

    let mut consent_without_selection = with_request();
    consent_without_selection.consent = MessageField::some(Default::default());
    assert!(!presentation(&consent_without_selection));

    let mut response_without_consent = selected.clone();
    response_without_consent.authorization_response = MessageField::some(Default::default());
    assert!(!presentation(&response_without_consent));
}

#[test]
fn presentation_snapshot_preserves_legacy_and_typed_dcql_wire() -> Result<(), super::ConvertError> {
    // These fixtures were encoded with the OpenID4VP 0.4 and 0.5 descriptors.
    // Wallet retains the request projection verbatim and leaves DCQL semantics to OpenID4VP.
    const LEGACY: &[u8] = b"\x0aeJc{\x22credentials\x22:[{\x22id\x22:\x22pid\x22,\x22format\x22:\x22mso_mdoc\x22,\x22meta\x22:{\x22doctype_value\x22:\x22org.iso.18013.5.1.mDL\x22}}]}";
    const TYPED: &[u8] = b"\x0a?\x9a\x01<\x0a:\x0a\x03pid\x12\x08mso_mdoc\x22){\x22doctype_value\x22:\x22org.iso.18013.5.1.mDL\x22}";

    for fixture in [LEGACY, TYPED] {
        validate_flow_state_payload(wallet::FlowKind::Presentation, fixture)?;
        let mut wire = fixture;
        let snapshot =
            pb::OpenId4VpPresentationSnapshot::decode(&mut wire).map_err(|_| invalid_snapshot())?;
        assert_eq!(snapshot.encode_to_vec(), fixture);
    }

    for snapshot in [b"\x0a\x05\x4a\x04\x7b".as_slice(), b"\x0a\x03\x9a\x01\x01"] {
        assert_eq!(
            validate_flow_state_payload(wallet::FlowKind::Presentation, snapshot),
            Err(invalid_snapshot())
        );
    }
    Ok(())
}

fn invalid_snapshot() -> super::ConvertError {
    super::ConvertError::new(super::ConvertErrorReason::InvalidFlowStatePayload)
}
