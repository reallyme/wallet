// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve the OIDF HTTP profile while deriving every message shape from protobuf.

use reallyme_wallet_proto_codec::{wallet_proto_to_json, WalletProtoJson};
use serde_json::{Number, Value};

use super::{strict_json_value::StrictJsonValue, Problem};

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

pub(super) trait HarnessProtoJson: WalletProtoJson {}
impl HarnessProtoJson for pb::OidfHarnessHealthResponse {}
impl HarnessProtoJson for pb::OidfHarnessLaunchRecord {}
impl HarnessProtoJson for pb::OidfHarnessProblemResponse {}

/// Project generated messages into the established OIDF control-plane JSON.
///
/// This profile uses numeric counters and lowercase enum names, whereas
/// ProtoJSON uses strings for uint64 and schema symbols for enums. Only those
/// representations change; schemas own the fields, presence and enum values.
pub(super) fn encode<M: HarnessProtoJson>(message: &M) -> Result<Vec<u8>, Problem> {
    let canonical = wallet_proto_to_json(message).map_err(|_| Problem::ServerError)?;
    let mut projected: StrictJsonValue =
        reallyme_codec::json::from_slice(canonical.as_bytes(), None)
            .map_err(|_| Problem::ServerError)?;
    project_value(projected.as_value_mut())?;
    serde_json::to_vec(projected.as_value()).map_err(|_| Problem::ServerError)
}

fn project_value(value: &mut Value) -> Result<(), Problem> {
    match value {
        Value::Object(object) => {
            for (name, value) in object {
                if matches!(
                    name.as_str(),
                    "session_id"
                        | "request_object_bytes"
                        | "request_uri_bytes"
                        | "parameter_count"
                        | "request_count"
                ) {
                    if let Value::String(text) = value {
                        let number = text.parse::<u64>().map_err(|_| Problem::ServerError)?;
                        *value = Value::Number(Number::from(number));
                    }
                } else if matches!(
                    name.as_str(),
                    "status" | "kind" | "method" | "failure_reason" | "title" | "error"
                ) {
                    if let Value::String(text) = value {
                        let prefixes = [
                            "OIDF_HARNESS_HEALTH_STATUS_",
                            "OIDF_HARNESS_LAUNCH_STATUS_",
                            "OIDF_WALLET_FLOW_STATUS_",
                            "OIDF_WALLET_FLOW_ERROR_REASON_",
                            "OIDF_HARNESS_TRANSPORT_KIND_",
                            "OIDF_HARNESS_REQUEST_URI_METHOD_",
                            "OIDF_HARNESS_PROBLEM_REASON_",
                        ];
                        if let Some(symbol) = prefixes
                            .iter()
                            .find_map(|prefix| text.strip_prefix(*prefix))
                        {
                            *text = symbol.to_ascii_lowercase();
                        }
                    }
                }
                project_value(value)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                project_value(value)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

#[cfg(test)]
#[path = "oidf_harness_json_tests.rs"]
mod tests;
