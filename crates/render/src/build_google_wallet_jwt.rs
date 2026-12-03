// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Build and check the Google Wallet "Save to Google Wallet" JWT.
//!
//! Wallet constructs the claim set itself so a signer can only sign it. The
//! signer's output must be an RS256 compact JWS whose payload segment is
//! exactly the claims Wallet built.

use reallyme_codec_proto::generated::proto::reallyme::codec::v1::codec_json_value::Kind;
use reallyme_jose::{api::contract::JoseJwsInspectRequest, jws::inspect_compact_jws};
use reallyme_wallet_types::UnixTimestamp;
use serde_json::{json, Value};
use url::Url;
use zeroize::Zeroizing;

use crate::{RenderError, RenderErrorReason, RenderResult};

const GOOGLE_WALLET_AUDIENCE: &str = "google";
const GOOGLE_WALLET_TOKEN_TYPE: &str = "savetowallet";
const GOOGLE_WALLET_SIGNING_ALGORITHM: &str = "RS256";
const MAX_GOOGLE_ISSUER_BYTES: usize = 320;
const MAX_GOOGLE_ORIGINS: usize = 10;
const MAX_GOOGLE_ORIGIN_BYTES: usize = 256;

/// Claims configuration for the Google Wallet save JWT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleWalletJwtConfig {
    /// Service-account email that signs the JWT (`iss`).
    pub issuer: String,
    /// HTTPS origins allowed to present the save button (`origins`).
    pub origins: Vec<String>,
}

impl GoogleWalletJwtConfig {
    fn validate(&self) -> RenderResult<()> {
        let issuer_valid = !self.issuer.is_empty()
            && self.issuer.len() <= MAX_GOOGLE_ISSUER_BYTES
            && self.issuer.bytes().all(|byte| byte.is_ascii_graphic())
            && self
                .issuer
                .split_once('@')
                .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'));
        if !issuer_valid || self.origins.len() > MAX_GOOGLE_ORIGINS {
            return Err(RenderError::new(RenderErrorReason::InvalidRenderConfig));
        }
        for origin in &self.origins {
            let url = Url::parse(origin)
                .map_err(|_| RenderError::new(RenderErrorReason::InvalidRenderConfig))?;
            if origin.len() > MAX_GOOGLE_ORIGIN_BYTES
                || url.scheme() != "https"
                || url.host_str().is_none()
                || url.origin().ascii_serialization() != *origin
            {
                return Err(RenderError::new(RenderErrorReason::InvalidRenderConfig));
            }
        }
        Ok(())
    }
}

/// Serialize the complete claim set for one generic object.
pub(crate) fn google_wallet_claims(
    config: &GoogleWalletJwtConfig,
    generic_object: Value,
    issued_at: UnixTimestamp,
) -> RenderResult<Zeroizing<Vec<u8>>> {
    config.validate()?;
    let claims = json!({
        "iss": config.issuer,
        "aud": GOOGLE_WALLET_AUDIENCE,
        "typ": GOOGLE_WALLET_TOKEN_TYPE,
        "iat": issued_at.as_seconds(),
        "origins": config.origins,
        "payload": { "genericObjects": [generic_object] }
    });
    serde_json::to_vec(&claims)
        .map(Zeroizing::new)
        .map_err(|_| RenderError::new(RenderErrorReason::SerializationFailed))
}

/// Require an RS256 compact JWS whose payload is exactly `expected_claims`.
pub(crate) fn validate_signed_google_jwt(token: &[u8], expected_claims: &[u8]) -> RenderResult<()> {
    let token = std::str::from_utf8(token)
        .map_err(|_| RenderError::new(RenderErrorReason::SigningFailed))?;
    // Inspection owns JOSE framing and canonical base64url admission. It does
    // not authenticate a signature: the injected signer owns that operation.
    let inspected = inspect_compact_jws(&JoseJwsInspectRequest::default().with_compact(token))
        .map_err(|_| RenderError::new(RenderErrorReason::SigningFailed))?;
    let header = reallyme_codec::json::decode(inspected.protected_header_json.as_slice(), None)
        .map_err(|_| RenderError::new(RenderErrorReason::SigningFailed))?;
    let Some(Kind::ObjectValue(object)) = header
        .value
        .as_option()
        .and_then(|value| value.kind.as_ref())
    else {
        return Err(RenderError::new(RenderErrorReason::SigningFailed));
    };
    let algorithm = object
        .members
        .iter()
        .find(|member| member.name.as_str() == "alg")
        .and_then(|member| member.value.as_option())
        .and_then(|value| value.kind.as_ref());
    let valid_algorithm = matches!(algorithm, Some(Kind::StringValue(name)) if name.as_str() == GOOGLE_WALLET_SIGNING_ALGORITHM);
    let unsupported_semantics = object
        .members
        .iter()
        .any(|member| matches!(member.name.as_str(), "crit" | "b64"));
    if !valid_algorithm || unsupported_semantics || inspected.payload.as_slice() != expected_claims
    {
        return Err(RenderError::new(RenderErrorReason::SigningFailed));
    }
    Ok(())
}
