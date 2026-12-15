// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Execute local Wallet notification commands within protected transactions.

use reallyme_wallet_lifecycle::WalletLifecycleState;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    wallet_notification::{
        decode_wallet_notification_inbox, decode_wallet_notification_request,
        encode_wallet_notification_inbox, encode_wallet_notification_response,
        validate_wallet_notification_event, MAX_NOTIFICATION_INBOX_ENTRIES,
        NOTIFICATION_HOLDER_SCOPE_BYTES,
    },
    ProtoResult,
};
use reallyme_wallet_storage::{
    WalletNotificationAccess as Access, WalletNotificationResult as Result,
    WalletNotificationStore, WalletNotificationTransaction,
};
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use pb::wallet_notification_request::Operation;
use pb::wallet_notification_response::Outcome;
use pb::{
    WalletNotificationDeliveryOutcome as Delivery, WalletNotificationErrorReason as Reason,
    WalletNotificationSubscriptionState as State, WalletNotificationTopic as Topic,
};

const FIRST_SEQUENCE: u64 = 1;

/// Run a generated command in the current holder's protected Wallet inbox.
pub fn execute_wallet_notification_v1(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletNotificationStore,
    wire: &[u8],
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let Ok(request) = decode_wallet_notification_request(wire) else {
        return failure(Reason::InvalidRequest);
    };
    let Some(command) = request.operation.as_ref() else {
        return failure(Reason::InvalidRequest);
    };
    let access = match command {
        Operation::Subscribe(_) => Access::Subscribe,
        Operation::Unsubscribe(_) => Access::Unsubscribe,
        Operation::List(_) => Access::List,
        Operation::Acknowledge(_) => Access::Acknowledge,
    };

    let result = store.transact_notifications(wallet, access, |tx| {
        let (mut inbox, _) = read_bound_inbox(wallet, tx)?;
        let (outcome, changed) = apply_command(&mut inbox, command)?;
        // Produce the complete response before staging the write, so a
        // response-framing failure cannot commit an invisible mutation.
        let response = pb::WalletNotificationResponse::default().with_outcome(outcome);
        let wire =
            encode_wallet_notification_response(&response).map_err(|_| Reason::Unavailable)?;
        if changed {
            write_inbox(tx, &inbox)?;
        }
        Ok(wire)
    });
    match result {
        Ok(wire) => Ok(wire),
        Err(error) => failure(error.reason),
    }
}

/// Deliver a completed-presentation event under the inbox's producer authority.
///
/// Only a trusted host may supply a delivered event and its durable source
/// sequence. The sequence advances in the same write as the pending record.
pub fn deliver_wallet_notification(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletNotificationStore,
    event: &pb::WalletNotificationEvent,
) -> Result<Delivery> {
    validate_wallet_notification_event(event).map_err(|_| Reason::InvalidRequest)?;
    store.transact_notifications(wallet, Access::Deliver, |tx| {
        let (mut inbox, observed_at) = read_bound_inbox(wallet, tx)?;
        if event.occurred_at_unix > observed_at.as_seconds() {
            return Err(Reason::InvalidRequest.into());
        }
        if event.source_sequence <= inbox.processed_source_sequence {
            return Ok(Delivery::AlreadyProcessed);
        }
        if inbox.processed_source_sequence.checked_add(FIRST_SEQUENCE)
            != Some(event.source_sequence)
        {
            return Err(Reason::SourceSequenceConflict.into());
        }

        let subscribed = inbox
            .subscription
            .as_option()
            .ok_or(Reason::InvalidStoredRecord)?
            .state
            .as_known()
            == Some(State::Enabled);
        let outcome = if subscribed {
            queue_notification(&mut inbox, event)?;
            Delivery::Queued
        } else {
            Delivery::SkippedNoSubscription
        };
        inbox.processed_source_sequence = event.source_sequence;
        write_inbox(tx, &inbox)?;
        Ok(outcome)
    })
}

fn failure(reason: Reason) -> ProtoResult<Zeroizing<Vec<u8>>> {
    encode_wallet_notification_response(
        &pb::WalletNotificationResponse::default().with_outcome(Outcome::Error(reason.into())),
    )
}

fn read_bound_inbox(
    wallet: &NonEmptyIdentifier,
    tx: &mut dyn WalletNotificationTransaction,
) -> Result<(pb::WalletNotificationInboxRecord, UnixTimestamp)> {
    let authority = tx.authorize()?;
    let lifecycle = tx.wallet_lifecycle()?;
    if wallet != &authority.wallet_instance_id
        || wallet != lifecycle.wallet_instance_id()
        || lifecycle.state() != WalletLifecycleState::Active
        || authority.holder_scope_sha256 == [0; NOTIFICATION_HOLDER_SCOPE_BYTES]
    {
        return Err(Reason::Denied.into());
    }
    let inbox = if let Some(wire) = tx.read_inbox()? {
        let record =
            decode_wallet_notification_inbox(&wire).map_err(|_| Reason::InvalidStoredRecord)?;
        if record.wallet_instance_id.as_str() != wallet.as_str()
            || !bool::from(
                record
                    .holder_scope_sha256
                    .as_slice()
                    .ct_eq(&authority.holder_scope_sha256),
            )
        {
            return Err(Reason::InvalidStoredRecord.into());
        }
        record
    } else {
        pb::WalletNotificationInboxRecord::default()
            .with_wallet_instance_id(wallet.as_str())
            .with_holder_scope_sha256(authority.holder_scope_sha256.to_vec())
            .with_subscription(
                pb::WalletNotificationSubscription::default()
                    .with_topic(Topic::PresentationCompleted)
                    .with_state(State::Disabled),
            )
    };
    Ok((inbox, authority.observed_at))
}

fn write_inbox(
    tx: &mut dyn WalletNotificationTransaction,
    inbox: &pb::WalletNotificationInboxRecord,
) -> Result<()> {
    let wire = encode_wallet_notification_inbox(inbox).map_err(|_| Reason::InvalidStoredRecord)?;
    tx.write_inbox(&wire)
}

fn apply_command(
    inbox: &mut pb::WalletNotificationInboxRecord,
    command: &Operation,
) -> Result<(Outcome, bool)> {
    match command {
        Operation::Subscribe(change) => {
            let (subscription, changed) = change_subscription(inbox, change, State::Enabled)?;
            Ok((Outcome::Subscribed(Box::new(subscription)), changed))
        }
        Operation::Unsubscribe(change) => {
            let (subscription, changed) = change_subscription(inbox, change, State::Disabled)?;
            Ok((Outcome::Unsubscribed(Box::new(subscription)), changed))
        }
        Operation::List(query) => {
            let page = list_pending(inbox, query)?;
            Ok((Outcome::Page(Box::new(page)), false))
        }
        Operation::Acknowledge(acknowledge) => {
            let changed = acknowledge_notification(inbox, acknowledge.sequence)?;
            let outcome = pb::WalletNotificationAcknowledgement::default()
                .with_sequence(acknowledge.sequence);
            Ok((Outcome::Acknowledged(Box::new(outcome)), changed))
        }
    }
}

fn change_subscription(
    inbox: &mut pb::WalletNotificationInboxRecord,
    request: &pb::ChangeWalletNotificationSubscriptionRequest,
    desired_state: State,
) -> Result<(pb::WalletNotificationSubscription, bool)> {
    let subscription = inbox
        .subscription
        .as_option_mut()
        .ok_or(Reason::InvalidStoredRecord)?;
    let expected = request.expected_revision.ok_or(Reason::InvalidRequest)?;
    let current = subscription
        .state
        .as_known()
        .ok_or(Reason::InvalidStoredRecord)?;
    if current == desired_state
        && (expected == subscription.revision
            || expected.checked_add(FIRST_SEQUENCE) == Some(subscription.revision))
    {
        return Ok((subscription.clone(), false));
    }
    if expected != subscription.revision {
        return Err(Reason::RevisionConflict.into());
    }
    subscription.revision = expected
        .checked_add(FIRST_SEQUENCE)
        .ok_or(Reason::RevisionConflict)?;
    subscription.state = desired_state.into();
    Ok((subscription.clone(), true))
}

fn list_pending(
    inbox: &pb::WalletNotificationInboxRecord,
    query: &pb::ListWalletNotificationsRequest,
) -> Result<pb::WalletNotificationPage> {
    if query.after_sequence > head(inbox)? {
        return Err(Reason::InvalidRequest.into());
    }
    let limit = usize::try_from(query.page_size).map_err(|_| Reason::InvalidRequest)?;
    let mut notifications = Vec::with_capacity(limit);
    let mut next_after_sequence = None;

    for entry in inbox.entries.iter().filter(|entry| !entry.acknowledged) {
        let notification = entry
            .notification
            .as_option()
            .ok_or(Reason::InvalidStoredRecord)?;
        if notification.sequence <= query.after_sequence {
            continue;
        }
        if notifications.len() == limit {
            next_after_sequence = notifications
                .last()
                .map(|item: &pb::WalletNotification| item.sequence);
            break;
        }
        notifications.push(notification.clone());
    }
    let subscription = inbox
        .subscription
        .as_option()
        .ok_or(Reason::InvalidStoredRecord)?;
    let mut page = pb::WalletNotificationPage::default()
        .with_subscription(subscription.clone())
        .with_notifications(notifications);
    page.next_after_sequence = next_after_sequence;
    Ok(page)
}

fn acknowledge_notification(
    inbox: &mut pb::WalletNotificationInboxRecord,
    sequence: u64,
) -> Result<bool> {
    if sequence <= inbox.acknowledged_through {
        return Ok(false);
    }
    let relative = sequence
        .checked_sub(inbox.acknowledged_through)
        .and_then(|offset| offset.checked_sub(FIRST_SEQUENCE))
        .ok_or(Reason::NotFound)?;
    let index = usize::try_from(relative).map_err(|_| Reason::NotFound)?;
    let entry = inbox.entries.get_mut(index).ok_or(Reason::NotFound)?;
    if entry.acknowledged {
        return Ok(false);
    }
    entry.acknowledged = true;

    let retired = inbox
        .entries
        .iter()
        .take_while(|entry| entry.acknowledged)
        .count();
    let retired_count = u64::try_from(retired).map_err(|_| Reason::InvalidStoredRecord)?;
    inbox.acknowledged_through = inbox
        .acknowledged_through
        .checked_add(retired_count)
        .ok_or(Reason::InvalidStoredRecord)?;
    // A monotonic retired prefix preserves old acknowledgement retries without
    // keeping one tombstone per notification.
    if retired != 0 {
        inbox.entries = inbox.entries.iter().skip(retired).cloned().collect();
    }
    Ok(true)
}

fn queue_notification(
    inbox: &mut pb::WalletNotificationInboxRecord,
    event: &pb::WalletNotificationEvent,
) -> Result<()> {
    if inbox.entries.len() >= MAX_NOTIFICATION_INBOX_ENTRIES {
        return Err(Reason::CapacityExceeded.into());
    }
    let sequence = head(inbox)?
        .checked_add(FIRST_SEQUENCE)
        .ok_or(Reason::CapacityExceeded)?;
    let notification = pb::WalletNotification::default()
        .with_sequence(sequence)
        .with_topic(event.topic)
        .with_occurred_at_unix(event.occurred_at_unix);
    inbox
        .entries
        .push(pb::WalletNotificationStoredEntry::default().with_notification(notification));
    Ok(())
}

fn head(inbox: &pb::WalletNotificationInboxRecord) -> Result<u64> {
    let retained = u64::try_from(inbox.entries.len()).map_err(|_| Reason::InvalidStoredRecord)?;
    inbox
        .acknowledged_through
        .checked_add(retained)
        .ok_or_else(|| Reason::InvalidStoredRecord.into())
}

#[cfg(test)]
#[path = "execute_wallet_notification_tests.rs"]
mod tests;
