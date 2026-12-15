// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used, reason = "assert synthetic inbox fixtures")]

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use reallyme_wallet_lifecycle::{
    restore_wallet_lifecycle, WalletLifecycleEvent, WalletLifecycleEvidenceKind,
    WalletLifecycleEvidenceRecord, WalletLifecycleRecord,
};
use reallyme_wallet_proto_codec::wallet_notification::{
    decode_wallet_notification_response, encode_wallet_notification_request,
};
use reallyme_wallet_storage::{WalletNotificationAuthority, WalletNotificationStore};

use super::{
    deliver_wallet_notification, execute_wallet_notification_v1, pb, Access, Delivery,
    NonEmptyIdentifier, Operation, Outcome, Reason, Result, State, Topic, UnixTimestamp,
    WalletLifecycleState, WalletNotificationTransaction, Zeroizing, MAX_NOTIFICATION_INBOX_ENTRIES,
};

const NOW: i64 = 1_800_000_000;
const WALLET: &str = "notification-wallet";
const HOLDER: [u8; 32] = [7; 32];

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "wallet-notification-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&directory).expect("create private notification fixture directory");
        Self(directory)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestStore<'a> {
    directory: &'a Path,
    holder: [u8; 32],
    actor: Actor,
    reject_commit: bool,
    lifecycle_state: WalletLifecycleState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Actor {
    Holder,
    Producer,
    Denied,
}

impl<'a> TestStore<'a> {
    fn new(directory: &'a TestDirectory, actor: Actor) -> Self {
        Self {
            directory: &directory.0,
            holder: HOLDER,
            actor,
            reject_commit: false,
            lifecycle_state: WalletLifecycleState::Active,
        }
    }

    fn record(&self) -> PathBuf {
        self.directory.join("inbox.pb")
    }

    fn persist(&self, bytes: &[u8]) -> Result<()> {
        let prepared = self.directory.join("pending.pb");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&prepared)
            .map_err(|_| Reason::Unavailable)?;
        file.write_all(bytes).map_err(|_| Reason::Unavailable)?;
        file.sync_all().map_err(|_| Reason::Unavailable)?;
        fs::rename(prepared, self.record()).map_err(|_| Reason::Unavailable)?;
        File::open(self.directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Reason::Unavailable.into())
    }
}

impl WalletNotificationStore for TestStore<'_> {
    fn transact_notifications<T>(
        &mut self,
        wallet: &NonEmptyIdentifier,
        access: Access,
        operation: impl FnOnce(&mut dyn WalletNotificationTransaction) -> Result<T>,
    ) -> Result<T> {
        let mut transaction = TestTransaction {
            store: self,
            wallet,
            access,
            staged: None,
        };
        let response = operation(&mut transaction)?;
        if self.reject_commit {
            return Err(Reason::Denied.into());
        }
        if let Some(bytes) = transaction.staged.as_ref() {
            self.persist(bytes)?;
        }
        Ok(response)
    }
}

struct TestTransaction<'a, 'b> {
    store: &'a TestStore<'b>,
    wallet: &'a NonEmptyIdentifier,
    access: Access,
    staged: Option<Zeroizing<Vec<u8>>>,
}

impl WalletNotificationTransaction for TestTransaction<'_, '_> {
    fn authorize(&mut self) -> Result<WalletNotificationAuthority> {
        let required = if self.access == Access::Deliver {
            Actor::Producer
        } else {
            Actor::Holder
        };
        if self.store.actor != required || self.wallet.as_str() != WALLET {
            return Err(Reason::Denied.into());
        }
        Ok(WalletNotificationAuthority {
            wallet_instance_id: id(WALLET),
            holder_scope_sha256: self.store.holder,
            observed_at: now(),
        })
    }

    fn wallet_lifecycle(&mut self) -> Result<WalletLifecycleRecord> {
        let (event, kind) = if self.store.lifecycle_state == WalletLifecycleState::Suspended {
            (
                WalletLifecycleEvent::Suspend,
                WalletLifecycleEvidenceKind::Suspension,
            )
        } else {
            (
                WalletLifecycleEvent::CompleteProvisioning,
                WalletLifecycleEvidenceKind::Provisioning,
            )
        };
        let evidence = WalletLifecycleEvidenceRecord {
            id: id("fixture-lifecycle-evidence"),
            wallet_instance_id: id(WALLET),
            event,
            kind,
            occurred_at: now(),
            authority_id: id("fixture-authority"),
            evidence_ref: id("fixture-record"),
            evidence_digest: vec![1],
        };
        restore_wallet_lifecycle(
            id(WALLET),
            self.store.lifecycle_state,
            now(),
            Some(event),
            None,
            None,
            Some(evidence),
        )
        .map_err(|_| Reason::Unavailable.into())
    }

    fn read_inbox(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match fs::read(self.store.record()) {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Reason::Unavailable.into()),
        }
    }

    fn write_inbox(&mut self, bytes: &[u8]) -> Result<()> {
        self.staged = Some(Zeroizing::new(bytes.to_vec()));
        Ok(())
    }
}

fn id(value: &str) -> NonEmptyIdentifier {
    NonEmptyIdentifier::try_from(value).expect("valid fixture ID")
}

fn now() -> UnixTimestamp {
    UnixTimestamp::from_seconds(NOW).expect("valid fixture time")
}

fn change(revision: u64) -> Box<pb::ChangeWalletNotificationSubscriptionRequest> {
    Box::new(
        pb::ChangeWalletNotificationSubscriptionRequest::default()
            .with_topic(Topic::PresentationCompleted)
            .with_expected_revision(revision),
    )
}

fn event(source_sequence: u64) -> pb::WalletNotificationEvent {
    pb::WalletNotificationEvent::default()
        .with_source_sequence(source_sequence)
        .with_topic(Topic::PresentationCompleted)
        .with_occurred_at_unix(NOW)
}

fn query(after: u64, page_size: u32) -> Operation {
    Operation::List(Box::new(
        pb::ListWalletNotificationsRequest::default()
            .with_after_sequence(after)
            .with_page_size(page_size),
    ))
}

fn ack(sequence: u64) -> Operation {
    Operation::Acknowledge(Box::new(
        pb::AcknowledgeWalletNotificationRequest::default().with_sequence(sequence),
    ))
}

fn command_at(
    wallet: &NonEmptyIdentifier,
    store: &mut TestStore<'_>,
    operation: Operation,
) -> Outcome {
    let request = pb::WalletNotificationRequest::default().with_operation(operation);
    let wire = encode_wallet_notification_request(&request).expect("valid request");
    response(store, wallet, &wire)
}

fn command(store: &mut TestStore<'_>, operation: Operation) -> Outcome {
    command_at(&id(WALLET), store, operation)
}

fn response(store: &mut TestStore<'_>, wallet: &NonEmptyIdentifier, wire: &[u8]) -> Outcome {
    let result = execute_wallet_notification_v1(wallet, store, wire).expect("bounded response");
    let mut response = decode_wallet_notification_response(&result).expect("typed response");
    response.outcome.take().expect("selected outcome")
}

#[test]
fn subscription_delivery_pages_and_acknowledgement_survive_reopening() {
    let directory = TestDirectory::new();
    let mut holder = TestStore::new(&directory, Actor::Holder);
    let first = command(&mut holder, Operation::Subscribe(change(0)));
    let replay = command(&mut holder, Operation::Subscribe(change(0)));
    assert_eq!(first, replay);
    assert!(matches!(first, Outcome::Subscribed(ref sub) if sub.revision == 1));

    let mut producer = TestStore::new(&directory, Actor::Producer);
    for sequence in 1..=3 {
        assert_eq!(
            deliver_wallet_notification(&id(WALLET), &mut producer, &event(sequence)),
            Ok(Delivery::Queued),
        );
    }
    assert_eq!(
        deliver_wallet_notification(&id(WALLET), &mut producer, &event(3)),
        Ok(Delivery::AlreadyProcessed),
    );

    assert!(matches!(
        command(&mut holder, query(0, 1)),
        Outcome::Page(ref page)
            if page.next_after_sequence == Some(1)
                && page.notifications.first().is_some_and(|row| row.sequence == 1)
    ));
    assert!(matches!(
        command(&mut holder, ack(2)),
        Outcome::Acknowledged(_)
    ));

    let mut holder = TestStore::new(&directory, Actor::Holder);
    assert!(matches!(
        command(&mut holder, query(1, 2)),
        Outcome::Page(ref page)
            if page.next_after_sequence.is_none()
                && page.notifications.iter().map(|row| row.sequence).eq([3])
    ));
    assert!(matches!(
        command(&mut holder, ack(1)),
        Outcome::Acknowledged(_)
    ));
    assert!(matches!(
        command(&mut holder, ack(2)),
        Outcome::Acknowledged(_)
    ));
    assert!(matches!(
        command(&mut holder, Operation::Unsubscribe(change(1))),
        Outcome::Unsubscribed(ref sub) if sub.revision == 2 && sub.state.as_known() == Some(State::Disabled)
    ));
    assert!(matches!(
        command(&mut holder, Operation::Subscribe(change(0))),
        Outcome::Error(reason) if reason.as_known() == Some(Reason::RevisionConflict)
    ));
    assert_eq!(
        deliver_wallet_notification(&id(WALLET), &mut producer, &event(4)),
        Ok(Delivery::SkippedNoSubscription),
    );
    assert!(matches!(
        command(&mut holder, query(0, 2)),
        Outcome::Page(ref page) if page.notifications.iter().map(|row| row.sequence).eq([3])
    ));
}

#[test]
fn wrong_wallet_revocation_malformed_input_and_failed_fence_do_not_change_state() {
    let directory = TestDirectory::new();
    let mut holder = TestStore::new(&directory, Actor::Holder);
    assert!(matches!(
        command_at(&id("other-wallet"), &mut holder, Operation::Subscribe(change(0))),
        Outcome::Error(reason) if reason.as_known() == Some(Reason::Denied)
    ));
    holder.lifecycle_state = WalletLifecycleState::Suspended;
    assert!(matches!(
        command(&mut holder, Operation::Subscribe(change(0))),
        Outcome::Error(reason) if reason.as_known() == Some(Reason::Denied)
    ));
    holder.lifecycle_state = WalletLifecycleState::Active;
    holder.reject_commit = true;
    assert!(matches!(
        command(&mut holder, Operation::Subscribe(change(0))),
        Outcome::Error(reason) if reason.as_known() == Some(Reason::Denied)
    ));
    assert!(!holder.record().exists());

    holder.reject_commit = false;
    assert!(matches!(
        response(&mut holder, &id(WALLET), &[0xff; 129]),
        Outcome::Error(reason) if reason.as_known() == Some(Reason::InvalidRequest)
    ));
    assert_eq!(
        deliver_wallet_notification(&id(WALLET), &mut holder, &event(1)),
        Err(Reason::Denied.into()),
    );
    assert!(matches!(
        command(&mut holder, Operation::Subscribe(change(0))),
        Outcome::Subscribed(_)
    ));
    holder.actor = Actor::Denied;
    assert!(matches!(
        command(&mut holder, query(0, 1)),
        Outcome::Error(reason) if reason.as_known() == Some(Reason::Denied)
    ));
    holder.actor = Actor::Holder;
    holder.holder = [8; 32];
    assert!(matches!(
        command(&mut holder, query(0, 1)),
        Outcome::Error(reason) if reason.as_known() == Some(Reason::InvalidStoredRecord)
    ));
}

#[test]
fn full_inbox_retries_delivery_without_skipping_the_source_sequence() {
    let directory = TestDirectory::new();
    let mut holder = TestStore::new(&directory, Actor::Holder);
    assert!(matches!(
        command(&mut holder, Operation::Subscribe(change(0))),
        Outcome::Subscribed(_)
    ));
    let mut producer = TestStore::new(&directory, Actor::Producer);
    assert_eq!(
        deliver_wallet_notification(&id(WALLET), &mut producer, &event(2)),
        Err(Reason::SourceSequenceConflict.into()),
    );

    let capacity = u64::try_from(MAX_NOTIFICATION_INBOX_ENTRIES).expect("fixture inbox capacity");
    for sequence in 1..=capacity {
        assert_eq!(
            deliver_wallet_notification(&id(WALLET), &mut producer, &event(sequence)),
            Ok(Delivery::Queued),
        );
    }
    let next = capacity.checked_add(1).expect("fixture next sequence");
    assert_eq!(
        deliver_wallet_notification(&id(WALLET), &mut producer, &event(next)),
        Err(Reason::CapacityExceeded.into()),
    );
    assert!(matches!(
        command(&mut holder, ack(next)),
        Outcome::Error(reason) if reason.as_known() == Some(Reason::NotFound)
    ));
    assert!(matches!(
        command(&mut holder, ack(1)),
        Outcome::Acknowledged(_)
    ));
    assert_eq!(
        deliver_wallet_notification(&id(WALLET), &mut producer, &event(next)),
        Ok(Delivery::Queued),
    );
}
