// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded protobuf framing for the local Wallet notification inbox.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use zeroize::Zeroizing;

use crate::decode::decode_message_with_limits;
use crate::encode::encode_message_with_limit;
use crate::{ProtoError, ProtoErrorReason, ProtoResult};

use pb::wallet_notification_request::Operation;
use pb::wallet_notification_response::Outcome;
use pb::{
    WalletNotificationErrorReason as Reason, WalletNotificationSubscriptionState as State,
    WalletNotificationTopic as Topic,
};

/// Maximum pending notifications returned by one inbox read.
pub const MAX_NOTIFICATION_PAGE_SIZE: u32 = 32;
/// Bound on the journal between the last retired sequence and the current head.
pub const MAX_NOTIFICATION_INBOX_ENTRIES: usize = 128;
/// Length of the durable holder scope supplied by the protected store.
pub const NOTIFICATION_HOLDER_SCOPE_BYTES: usize = 32;

const MAX_REQUEST_BYTES: usize = 128;
const MAX_RESPONSE_BYTES: usize = 4_096;
const MAX_INBOX_BYTES: usize = 16_384;
const MAX_ELEMENT_MEMORY_BYTES: usize = 32_768;

/// Decode and validate an untrusted inbox command before requesting authority.
pub fn decode_wallet_notification_request(
    wire: &[u8],
) -> ProtoResult<pb::WalletNotificationRequest> {
    let request = decode_message_with_limits(wire, MAX_REQUEST_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    validate_request(&request)?;
    Ok(request)
}

/// Encode a typed inbox command under the same limits as the runtime.
pub fn encode_wallet_notification_request(
    request: &pb::WalletNotificationRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_request(request)?;
    encode_message_with_limit(request, MAX_REQUEST_BYTES)
}

/// Decode a bounded response with one known, validated outcome.
pub fn decode_wallet_notification_response(
    wire: &[u8],
) -> ProtoResult<pb::WalletNotificationResponse> {
    let response = decode_message_with_limits(wire, MAX_RESPONSE_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    validate_response(&response)?;
    Ok(response)
}

/// Encode an inbox result or a typed Wallet error.
pub fn encode_wallet_notification_response(
    response: &pb::WalletNotificationResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_response(response)?;
    encode_message_with_limit(response, MAX_RESPONSE_BYTES)
}

/// Decode the inbox record after storage authenticates its namespace and bytes.
pub fn decode_wallet_notification_inbox(
    wire: &[u8],
) -> ProtoResult<pb::WalletNotificationInboxRecord> {
    let record = decode_message_with_limits(wire, MAX_INBOX_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    validate_inbox(&record)?;
    Ok(record)
}

/// Encode a complete validated inbox record for atomic protected storage.
pub fn encode_wallet_notification_inbox(
    record: &pb::WalletNotificationInboxRecord,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_inbox(record)?;
    encode_message_with_limit(record, MAX_INBOX_BYTES)
}

/// Validate the shape of an event from a configured trusted producer.
pub fn validate_wallet_notification_event(event: &pb::WalletNotificationEvent) -> ProtoResult<()> {
    if event.source_sequence == 0 {
        return Err(invalid());
    }
    validate_topic(event.topic.as_known())?;
    validate_time(event.occurred_at_unix)
}

fn validate_request(request: &pb::WalletNotificationRequest) -> ProtoResult<()> {
    match request.operation.as_ref().ok_or_else(invalid)? {
        Operation::Subscribe(change) | Operation::Unsubscribe(change) => {
            validate_topic(change.topic.as_known())?;
            change.expected_revision.ok_or_else(invalid)?;
        }
        Operation::List(list) => {
            if !(1..=MAX_NOTIFICATION_PAGE_SIZE).contains(&list.page_size) {
                return Err(invalid());
            }
        }
        Operation::Acknowledge(acknowledge) => {
            if acknowledge.sequence == 0 {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn validate_response(response: &pb::WalletNotificationResponse) -> ProtoResult<()> {
    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Subscribed(subscription) => {
            validate_subscription(subscription)?;
            if subscription.state.as_known() != Some(State::Enabled) {
                return Err(invalid());
            }
        }
        Outcome::Unsubscribed(subscription) => {
            validate_subscription(subscription)?;
            if subscription.state.as_known() != Some(State::Disabled) {
                return Err(invalid());
            }
        }
        Outcome::Page(page) => {
            validate_subscription(page.subscription.as_option().ok_or_else(invalid)?)?;
            let count = u32::try_from(page.notifications.len()).map_err(|_| invalid())?;
            if count > MAX_NOTIFICATION_PAGE_SIZE {
                return Err(invalid());
            }
            let mut previous = 0;
            for notification in page.notifications.iter() {
                validate_notification(notification)?;
                if notification.sequence <= previous {
                    return Err(invalid());
                }
                previous = notification.sequence;
            }
            if page
                .next_after_sequence
                .is_some_and(|next| next == 0 || next != previous)
            {
                return Err(invalid());
            }
        }
        Outcome::Acknowledged(acknowledgement) => {
            if acknowledgement.sequence == 0 {
                return Err(invalid());
            }
        }
        Outcome::Error(reason) => {
            if matches!(reason.as_known(), None | Some(Reason::Unspecified)) {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn validate_inbox(record: &pb::WalletNotificationInboxRecord) -> ProtoResult<()> {
    NonEmptyIdentifier::try_from(record.wallet_instance_id.as_str()).map_err(|_| invalid())?;
    if record.holder_scope_sha256.len() != NOTIFICATION_HOLDER_SCOPE_BYTES
        || !record.holder_scope_sha256.iter().any(|byte| *byte != 0)
        || record.entries.len() > MAX_NOTIFICATION_INBOX_ENTRIES
        || record
            .entries
            .first()
            .is_some_and(|entry| entry.acknowledged)
    {
        return Err(invalid());
    }
    validate_subscription(record.subscription.as_option().ok_or_else(invalid)?)?;

    let mut sequence = record.acknowledged_through;
    for entry in &record.entries {
        sequence = sequence.checked_add(1).ok_or_else(invalid)?;
        let notification = entry.notification.as_option().ok_or_else(invalid)?;
        validate_notification(notification)?;
        if notification.sequence != sequence {
            return Err(invalid());
        }
    }
    if sequence > record.processed_source_sequence {
        return Err(invalid());
    }
    Ok(())
}

fn validate_subscription(subscription: &pb::WalletNotificationSubscription) -> ProtoResult<()> {
    validate_topic(subscription.topic.as_known())?;
    match subscription.state.as_known() {
        Some(State::Disabled) => Ok(()),
        Some(State::Enabled) if subscription.revision != 0 => Ok(()),
        _ => Err(invalid()),
    }
}

fn validate_notification(notification: &pb::WalletNotification) -> ProtoResult<()> {
    if notification.sequence == 0 {
        return Err(invalid());
    }
    validate_topic(notification.topic.as_known())?;
    validate_time(notification.occurred_at_unix)
}

fn validate_topic(topic: Option<Topic>) -> ProtoResult<()> {
    if topic == Some(Topic::PresentationCompleted) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn validate_time(timestamp: i64) -> ProtoResult<()> {
    UnixTimestamp::from_seconds(timestamp)
        .map(|_| ())
        .map_err(|_| invalid())
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
