// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use super::encode;
use buffa::MessageField;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

#[test]
fn generated_control_plane_contract_preserves_numeric_zero_and_enum_profile() {
    let transport = pb::OidfHarnessTransportRecord {
        kind: pb::OidfHarnessTransportKind::OIDF_HARNESS_TRANSPORT_KIND_BROWSER_API.into(),
        request_count: Some(0),
        ..pb::OidfHarnessTransportRecord::default()
    };
    let record = pb::OidfHarnessLaunchRecord {
        session_id: Some(0),
        status: pb::OidfHarnessLaunchStatus::OIDF_HARNESS_LAUNCH_STATUS_FAILED.into(),
        transport: MessageField::some(transport),
        flow: MessageField::none(),
        failure_reason: Some(
            pb::OidfWalletFlowErrorReason::OIDF_WALLET_FLOW_ERROR_REASON_CONSENT_REJECTED.into(),
        ),
    };
    let bytes = encode(&record).expect("profile");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(value["session_id"], 0);
    assert_eq!(value["status"], "failed");
    assert_eq!(value["transport"]["kind"], "browser_api");
    assert_eq!(value["transport"]["request_count"], 0);
    assert_eq!(value["failure_reason"], "consent_rejected");
    assert!(value.get("flow").is_none());
}

#[test]
fn profile_preserves_large_counters_without_float_rounding() {
    let mut record = pb::OidfHarnessLaunchRecord::default();
    record.session_id = Some(u64::MAX);
    let bytes = encode(&record).expect("profile");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(value["session_id"].as_u64(), Some(u64::MAX));
}

#[test]
fn false_health_capability_remains_explicit() {
    let response = pb::OidfHarnessHealthResponse {
        status: pb::OidfHarnessHealthStatus::OIDF_HARNESS_HEALTH_STATUS_OK.into(),
        service: "oidf_wallet_harness".into(),
        composed_flow_driver_enabled: Some(false),
    };
    let value: serde_json::Value =
        serde_json::from_slice(&encode(&response).expect("profile")).expect("json");
    assert_eq!(value["composed_flow_driver_enabled"], false);
}

#[test]
fn generated_launch_record_matches_the_openid4vp_driver_fixture() {
    let record = pb::OidfHarnessLaunchRecord {
        session_id: Some(u64::MAX),
        status: pb::OidfHarnessLaunchStatus::OIDF_HARNESS_LAUNCH_STATUS_COMPLETED.into(),
        transport: MessageField::some(pb::OidfHarnessTransportRecord {
            kind: pb::OidfHarnessTransportKind::OIDF_HARNESS_TRANSPORT_KIND_BROWSER_API.into(),
            request_count: Some(1),
            ..Default::default()
        }),
        flow: MessageField::some(pb::OidfHarnessFlowRecord {
            status: pb::OidfWalletFlowStatus::OIDF_WALLET_FLOW_STATUS_DC_API_JWT_SUBMITTED.into(),
            redirect_uri: None,
        }),
        failure_reason: None,
    };
    let actual: serde_json::Value =
        serde_json::from_slice(&encode(&record).expect("profile")).expect("response JSON");
    let fixture: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/wallet-harness-launch-record.json"
    ))
    .expect("OpenID4VP driver fixture");
    assert_eq!(actual, fixture);
}
