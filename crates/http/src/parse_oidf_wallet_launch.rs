// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict decoding for OIDF authorization-request and Browser API launches.

use super::strict_json_value::{zeroize_json_value, StrictJsonValue};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use serde::Deserialize;
use serde_json::Value;
use url::form_urlencoded;
use zeroize::Zeroizing;

use super::{OidfBrowserApiRequest, Problem, MAX_BROWSER_API_REQUESTS};

const APPLICATION_JSON: &str = "application/json";
const FORM_URLENCODED: &str = "application/x-www-form-urlencoded";

pub(super) enum DecodedLaunch {
    AuthorizationRequest(String),
    BrowserApi {
        request: OidfBrowserApiRequest,
        submit_url: String,
    },
}

pub(super) fn decode_launch_body(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<DecodedLaunch, Problem> {
    if content_type.is_some_and(|value| media_type_is(value, FORM_URLENCODED)) {
        return std::str::from_utf8(body)
            .map(|value| DecodedLaunch::AuthorizationRequest(value.to_owned()))
            .map_err(|_| Problem::InvalidRequest);
    }

    if content_type.is_some_and(|value| media_type_is(value, APPLICATION_JSON)) {
        let mut json: StrictJsonValue =
            reallyme_codec::json::from_slice(body, None).map_err(|_| Problem::InvalidRequest)?;
        if let Some(digital) = json
            .as_value_mut()
            .get_mut("browser_api_request")
            .and_then(|browser| browser.get_mut("digital"))
        {
            project_protocol_data(digital)?;
        }
        let launch = pb::OidfWalletLaunchRequest::deserialize(json.as_value())
            .map_err(|_| Problem::InvalidRequest)?;
        return into_decoded_launch(launch);
    }

    Err(Problem::InvalidRequest)
}

fn media_type_is(value: &str, expected: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case(expected))
}

// The embedded protocol data can contain arbitrary JSON and exact integer
// values. Project just that field into the bytes field of the generated DTO.
fn project_protocol_data(request: &mut Value) -> Result<(), Problem> {
    let requests = request
        .get_mut("requests")
        .and_then(Value::as_array_mut)
        .ok_or(Problem::InvalidRequest)?;
    if requests.len() > MAX_BROWSER_API_REQUESTS {
        return Err(Problem::InvalidRequest);
    }
    for request in requests {
        let data = request.get_mut("data").ok_or(Problem::InvalidRequest)?;
        let encoded =
            Zeroizing::new(serde_json::to_vec(data).map_err(|_| Problem::InvalidRequest)?);
        let projected = reallyme_codec::base64::bytes_to_base64(encoded.as_slice());
        zeroize_json_value(data);
        *data = Value::String(projected);
    }
    Ok(())
}

fn into_decoded_launch(mut launch: pb::OidfWalletLaunchRequest) -> Result<DecodedLaunch, Problem> {
    let has_authorization_fields = launch.authorization_request.is_some()
        || launch.request.is_some()
        || launch.request_uri.is_some()
        || launch.request_uri_method.is_some()
        || launch.wallet_nonce.is_some()
        || launch.client_id.is_some()
        || launch.state.is_some();
    let has_browser_fields = launch.browser_api_request.is_set() || launch.submit_url.is_some();
    if has_authorization_fields && has_browser_fields {
        return Err(Problem::InvalidRequest);
    }

    if has_browser_fields {
        let mut browser_api_request = launch
            .browser_api_request
            .take()
            .ok_or(Problem::InvalidRequest)?;
        let submit_url = launch.submit_url.take().ok_or(Problem::InvalidRequest)?;
        let digital = browser_api_request
            .digital
            .take()
            .ok_or(Problem::InvalidRequest)?;
        return Ok(DecodedLaunch::BrowserApi {
            request: OidfBrowserApiRequest::try_from(digital)
                .map_err(|_| Problem::InvalidRequest)?,
            submit_url: take_text(submit_url),
        });
    }

    if let Some(authorization_request) = launch.authorization_request.take() {
        // A complete authorization request is exclusive. Sibling launch
        // parameters would otherwise be silently ignored.
        if launch.request.is_some()
            || launch.request_uri.is_some()
            || launch.request_uri_method.is_some()
            || launch.wallet_nonce.is_some()
            || launch.client_id.is_some()
            || launch.state.is_some()
        {
            return Err(Problem::InvalidRequest);
        }
        return Ok(DecodedLaunch::AuthorizationRequest(take_text(
            authorization_request,
        )));
    }

    let mut serializer = form_urlencoded::Serializer::new(String::new());
    append_optional_pair(
        &mut serializer,
        "request",
        launch.request.as_ref().map(|value| value.as_str()),
    );
    append_optional_pair(
        &mut serializer,
        "request_uri",
        launch.request_uri.as_ref().map(|value| value.as_str()),
    );
    append_optional_pair(
        &mut serializer,
        "request_uri_method",
        launch
            .request_uri_method
            .as_ref()
            .map(|value| value.as_str()),
    );
    append_optional_pair(
        &mut serializer,
        "wallet_nonce",
        launch.wallet_nonce.as_ref().map(|value| value.as_str()),
    );
    append_optional_pair(
        &mut serializer,
        "client_id",
        launch.client_id.as_ref().map(|value| value.as_str()),
    );
    append_optional_pair(
        &mut serializer,
        "state",
        launch.state.as_ref().map(|value| value.as_str()),
    );

    let query = serializer.finish();
    if query.is_empty() {
        return Err(Problem::InvalidRequest);
    }
    Ok(DecodedLaunch::AuthorizationRequest(query))
}

fn take_text(value: reallyme_wallet_proto::SecretString) -> String {
    let mut owner = value.into_zeroizing();
    core::mem::take(&mut *owner)
}

fn append_optional_pair(
    serializer: &mut form_urlencoded::Serializer<'_, String>,
    name: &'static str,
    value: Option<&str>,
) {
    if let Some(value) = value {
        serializer.append_pair(name, value);
    }
}

#[cfg(test)]
#[path = "parse_oidf_wallet_launch_tests.rs"]
mod tests;
