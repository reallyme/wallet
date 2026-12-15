// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Encode canonical conformance failures under the OIDF problem profile.

use super::{oidf_harness_json, response_with_content_type, PROBLEM_JSON};
use axum::{http::StatusCode, response::Response};
use reallyme_openid4vp_wallet::WalletErrorReason;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

#[derive(Debug, Clone, Copy)]
pub(super) enum Problem {
    InvalidRequest,
    NotFound,
    PayloadTooLarge,
    Unsupported,
    CapacityUnavailable,
    ServerError,
}

pub(super) fn wallet_problem_response(_reason: WalletErrorReason) -> Response {
    problem_response(Problem::InvalidRequest)
}

pub(super) fn problem_response(problem: Problem) -> Response {
    use pb::OidfHarnessProblemReason as Reason;
    let (status, reason) = match problem {
        Problem::InvalidRequest => (
            StatusCode::BAD_REQUEST,
            Reason::OIDF_HARNESS_PROBLEM_REASON_INVALID_REQUEST,
        ),
        Problem::NotFound => (
            StatusCode::NOT_FOUND,
            Reason::OIDF_HARNESS_PROBLEM_REASON_NOT_FOUND,
        ),
        Problem::PayloadTooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Reason::OIDF_HARNESS_PROBLEM_REASON_PAYLOAD_TOO_LARGE,
        ),
        Problem::Unsupported => (
            StatusCode::NOT_IMPLEMENTED,
            Reason::OIDF_HARNESS_PROBLEM_REASON_UNSUPPORTED,
        ),
        Problem::CapacityUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            Reason::OIDF_HARNESS_PROBLEM_REASON_CAPACITY_UNAVAILABLE,
        ),
        Problem::ServerError => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Reason::OIDF_HARNESS_PROBLEM_REASON_SERVER_ERROR,
        ),
    };
    let message = pb::OidfHarnessProblemResponse {
        r#type: "about:blank".into(),
        title: reason.into(),
        status: u32::from(status.as_u16()),
        error: reason.into(),
    };
    match oidf_harness_json::encode(&message) {
        Ok(body) => problem_body(status, body),
        // A framing failure must not recursively attempt to encode another
        // application failure. A bare HTTP 500 remains a transport failure.
        Err(_) => problem_body(StatusCode::INTERNAL_SERVER_ERROR, Vec::new()),
    }
}

fn problem_body(status: StatusCode, body: Vec<u8>) -> Response {
    response_with_content_type(status, PROBLEM_JSON, body)
}
