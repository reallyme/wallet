// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Map validated conformance state to its generated application contract.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

use super::oidf_wallet_harness_state::{
    LaunchRecord, LaunchStatus, RequestUriMethodRecord, TransportRecord,
};
use super::{OidfWalletFlowErrorReason, OidfWalletFlowStatus, Problem};
use buffa::MessageField;

impl LaunchRecord {
    pub(super) fn to_proto(&self) -> Result<pb::OidfHarnessLaunchRecord, Problem> {
        let status = match self.status {
            LaunchStatus::Completed => {
                pb::OidfHarnessLaunchStatus::OIDF_HARNESS_LAUNCH_STATUS_COMPLETED
            }
            LaunchStatus::Failed => pb::OidfHarnessLaunchStatus::OIDF_HARNESS_LAUNCH_STATUS_FAILED,
            LaunchStatus::Unsupported => {
                pb::OidfHarnessLaunchStatus::OIDF_HARNESS_LAUNCH_STATUS_UNSUPPORTED
            }
        };
        let flow = self.flow.as_ref().map(|flow| pb::OidfHarnessFlowRecord {
            status: flow_status(flow.status).into(),
            redirect_uri: flow
                .redirect_uri
                .as_ref()
                .map(|value| value.as_str().into()),
        });
        Ok(pb::OidfHarnessLaunchRecord {
            session_id: Some(self.session_id),
            status: status.into(),
            transport: MessageField::some(self.transport.to_proto()?),
            flow: flow.map_or_else(MessageField::none, MessageField::some),
            failure_reason: self.failure_reason.map(|reason| flow_error(reason).into()),
        })
    }
}

impl TransportRecord {
    fn to_proto(&self) -> Result<pb::OidfHarnessTransportRecord, Problem> {
        let mut result = pb::OidfHarnessTransportRecord::default();
        match self {
            Self::RequestJwt {
                request_object_bytes,
                expected_client_id_present,
                expected_wallet_nonce_present,
            } => {
                result.kind =
                    pb::OidfHarnessTransportKind::OIDF_HARNESS_TRANSPORT_KIND_REQUEST_JWT.into();
                result.request_object_bytes = Some(counter(*request_object_bytes)?);
                result.expected_client_id_present = Some(*expected_client_id_present);
                result.expected_wallet_nonce_present = Some(*expected_wallet_nonce_present);
            }
            Self::RequestUri {
                request_uri_bytes,
                method,
                wallet_nonce_present,
                expected_client_id_present,
            } => {
                result.kind =
                    pb::OidfHarnessTransportKind::OIDF_HARNESS_TRANSPORT_KIND_REQUEST_URI.into();
                result.request_uri_bytes = Some(counter(*request_uri_bytes)?);
                result.method = Some(
                    match method {
                        RequestUriMethodRecord::Get => {
                            pb::OidfHarnessRequestUriMethod::OIDF_HARNESS_REQUEST_URI_METHOD_GET
                        }
                        RequestUriMethodRecord::Post => {
                            pb::OidfHarnessRequestUriMethod::OIDF_HARNESS_REQUEST_URI_METHOD_POST
                        }
                    }
                    .into(),
                );
                result.wallet_nonce_present = Some(*wallet_nonce_present);
                result.expected_client_id_present = Some(*expected_client_id_present);
            }
            Self::InlineParams { parameter_count } => {
                result.kind =
                    pb::OidfHarnessTransportKind::OIDF_HARNESS_TRANSPORT_KIND_INLINE_PARAMS.into();
                result.parameter_count = Some(counter(*parameter_count)?);
            }
            Self::BrowserApi { request_count } => {
                result.kind =
                    pb::OidfHarnessTransportKind::OIDF_HARNESS_TRANSPORT_KIND_BROWSER_API.into();
                result.request_count = Some(counter(*request_count)?);
            }
        }
        Ok(result)
    }
}

fn counter(value: usize) -> Result<u64, Problem> {
    u64::try_from(value).map_err(|_| Problem::ServerError)
}

pub(super) const fn flow_status(status: OidfWalletFlowStatus) -> pb::OidfWalletFlowStatus {
    match status {
        OidfWalletFlowStatus::DirectPostJwtSubmitted => {
            pb::OidfWalletFlowStatus::OIDF_WALLET_FLOW_STATUS_DIRECT_POST_JWT_SUBMITTED
        }
        OidfWalletFlowStatus::DcApiJwtSubmitted => {
            pb::OidfWalletFlowStatus::OIDF_WALLET_FLOW_STATUS_DC_API_JWT_SUBMITTED
        }
    }
}

pub(super) const fn flow_error(reason: OidfWalletFlowErrorReason) -> pb::OidfWalletFlowErrorReason {
    use pb::OidfWalletFlowErrorReason as Wire;
    match reason {
        OidfWalletFlowErrorReason::Unsupported => Wire::OIDF_WALLET_FLOW_ERROR_REASON_UNSUPPORTED,
        OidfWalletFlowErrorReason::RequestResolutionFailed => {
            Wire::OIDF_WALLET_FLOW_ERROR_REASON_REQUEST_RESOLUTION_FAILED
        }
        OidfWalletFlowErrorReason::RequestVerificationFailed => {
            Wire::OIDF_WALLET_FLOW_ERROR_REASON_REQUEST_VERIFICATION_FAILED
        }
        OidfWalletFlowErrorReason::CredentialSelectionFailed => {
            Wire::OIDF_WALLET_FLOW_ERROR_REASON_CREDENTIAL_SELECTION_FAILED
        }
        OidfWalletFlowErrorReason::ConsentRejected => {
            Wire::OIDF_WALLET_FLOW_ERROR_REASON_CONSENT_REJECTED
        }
        OidfWalletFlowErrorReason::PresentationBuildFailed => {
            Wire::OIDF_WALLET_FLOW_ERROR_REASON_PRESENTATION_BUILD_FAILED
        }
        OidfWalletFlowErrorReason::ResponseEncryptionFailed => {
            Wire::OIDF_WALLET_FLOW_ERROR_REASON_RESPONSE_ENCRYPTION_FAILED
        }
        OidfWalletFlowErrorReason::DirectPostFailed => {
            Wire::OIDF_WALLET_FLOW_ERROR_REASON_DIRECT_POST_FAILED
        }
        OidfWalletFlowErrorReason::ResponseSubmissionFailed => {
            Wire::OIDF_WALLET_FLOW_ERROR_REASON_RESPONSE_SUBMISSION_FAILED
        }
    }
}
