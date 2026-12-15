// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::cell::Cell;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::mpsc;

use reallyme_wallet_lifecycle::{WalletExecutionError, WalletExecutionErrorReason};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::PresentationReconciliationRecord;
use reallyme_wallet_proto_codec::{
    decode::{decode_presentation_reconciliation_record, decode_transaction_log_entry},
    encode::{encode_presentation_reconciliation_record, encode_transaction_log_entry},
};
use reallyme_wallet_storage::{StorageError, StorageErrorReason, StorageResult};
use reallyme_wallet_types::{TransactionLogEntry, TransactionLogEntryId};

use super::super::super::{
    presentation_audit_id, PresentationReconciliationJournal, PresentationReservation,
};
use super::super::{
    refused, time, Clock, NonEmptyIdentifier, TransactionLogStore, TrustedConsentClock,
    WalletExecutionFence,
};
use super::{
    audit_entry, dispatch_and_record, encode, run_peer, wallet_execution_input_commitment, Client,
    HmacKey, HttpLookup, PendingPresentation, PresentationExecutionError,
    PresentationExecutionResult, Reason, TcpListener, TestError, WalletExecutionAuthorization,
    Zeroizing, BINDING_BYTES, BODY, TIMEOUT,
};

const JOURNAL: &str = "presentation.pb";
const AUDIT: &str = "audit.pb";
const FINISHED: &str = "finished";
const CHILD_STAGE: &str = "WALLET_PRESENTATION_CRASH_TEST_STAGE";
const CHILD_STATE: &str = "WALLET_PRESENTATION_CRASH_TEST_STATE";
const CHILD_ORIGIN: &str = "WALLET_PRESENTATION_CRASH_TEST_ORIGIN";

#[test]
fn killed_after_acceptance_restarts_without_a_second_post() -> Result<(), TestError> {
    let state = tempfile::tempdir()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = Fixture::new(state.path(), &origin)?;
    let mut binding = [0; BINDING_BYTES];
    binding[..32].copy_from_slice(fixture.authorization.operation_id());
    binding[32..].copy_from_slice(fixture.authorization.input_commitment());
    let (accepted, observed) = mpsc::sync_channel(1);
    let (killed, confirmed) = mpsc::sync_channel(1);
    let peer = std::thread::spawn(move || {
        run_peer(
            listener,
            &binding,
            crypto_sha2_256::digest(BODY).as_bytes(),
            || {
                accepted.send(()).map_err(|_| TestError::Peer)?;
                confirmed.recv_timeout(TIMEOUT).map_err(|_| TestError::Peer)
            },
        )
    });

    let mut host = ChildHost::start(state.path(), &origin, "dispatch")?;
    if observed.recv_timeout(TIMEOUT).is_err() {
        drop(host);
        peer.join().map_err(|_| TestError::Peer)??;
        return Err(TestError::Peer);
    }
    assert!(state.path().join(JOURNAL).is_file());
    assert!(!state.path().join(AUDIT).exists());
    assert!(!state.path().join(FINISHED).exists());
    host.0.kill()?;
    assert!(!host.0.wait()?.success());
    killed.send(()).map_err(|_| TestError::Peer)?;

    let mut restarted = ChildHost::start(state.path(), &origin, "recover")?;
    let restarted_status = restarted.wait()?;
    peer.join().map_err(|_| TestError::Peer)??;
    assert!(restarted_status.success());
    assert!(state.path().join(JOURNAL).is_file());
    assert_eq!(
        std::fs::read(state.path().join(FINISHED))?,
        fixture.reservation()?
    );
    let audit = fixture.audit()?.ok_or(TestError::Disposition)?;
    assert_eq!(audit.sequence, 1);
    assert_eq!(audit.occurred_at, time(3)?);
    assert_eq!(
        audit.id,
        presentation_audit_id(
            fixture.authorization.wallet(),
            fixture.authorization.operation_id()
        )?
    );
    reallyme_wallet_log::validate_transaction_log_entry(&audit)
        .map_err(|_| TestError::Disposition)?;
    Ok(())
}

#[test]
fn child_host() -> Result<(), TestError> {
    let Some(stage) = std::env::var_os(CHILD_STAGE) else {
        return Ok(());
    };
    let root = std::env::var_os(CHILD_STATE).ok_or(TestError::Disposition)?;
    let origin = std::env::var(CHILD_ORIGIN).map_err(|_| TestError::Disposition)?;
    let mut fixture = Fixture::new(Path::new(&root), &origin)?;
    let authority = Fixture::new(Path::new(&root), &origin)?;
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(TIMEOUT)
        .build()
        .map_err(|_| TestError::Client)?;
    match stage.to_str() {
        Some("dispatch") => {
            dispatch_and_record(
                fixture.pending()?,
                PresentationReservation::Recoverable(&authority),
                &Clock(Cell::new(time(3)?)),
                time(1)?..time(10)?,
                |_, _| Ok(None),
                |authorization, endpoint| {
                    client
                        .post(endpoint)
                        .header("x-operation-id", encode(authorization.operation_id()))
                        .header(
                            "x-input-commitment",
                            encode(authorization.input_commitment()),
                        )
                        .body(BODY)
                        .send()
                        .map_err(|_| PresentationExecutionError::new(Reason::TransportUncertain))
                },
            )?;
            // The verifier withholds its response until the parent has killed this process.
            Err(TestError::Disposition)
        }
        Some("recover") => {
            let record = Zeroizing::new(std::fs::read(fixture.root.join(JOURNAL))?);
            let pending = PendingPresentation::restore_from_journal(
                authority.authorization.wallet(),
                authority.authorization.operation_id(),
                &record,
            )?;
            let mut lookup = HttpLookup {
                client,
                origin,
                key: HmacKey::from_slice(&super::PEER_KEY).map_err(|_| TestError::Peer)?,
            };
            pending
                .reconcile(&mut lookup, &authority, &mut fixture)?
                .ok_or(TestError::Disposition)?;
            Ok(())
        }
        _ => Err(TestError::Disposition),
    }
}

#[test]
fn journal_rejects_wrong_identity_and_malformed_records() -> Result<(), TestError> {
    let state = tempfile::tempdir()?;
    let fixture = Fixture::new(state.path(), "https://verifier.example")?;
    let pending = fixture.pending()?;
    let clock = Clock(Cell::new(time(3)?));
    dispatch_and_record(
        pending,
        PresentationReservation::Recoverable(&fixture),
        &clock,
        time(1)?..time(10)?,
        |_, _| Ok(None),
        |_, _| Ok(()),
    )?;

    let record = Zeroizing::new(std::fs::read(fixture.root.join(JOURNAL))?);
    let wallet = fixture.authorization.wallet();
    let operation = fixture.authorization.operation_id();
    let other = NonEmptyIdentifier::try_from("different-wallet").map_err(|_| refused())?;
    let rejected = |result: PresentationExecutionResult<PendingPresentation>| {
        assert!(
            matches!(result, Err(error) if error.reason == Reason::ReconciliationJournalRejected)
        );
    };
    rejected(PendingPresentation::restore_from_journal(
        &other, operation, &record,
    ));
    rejected(PendingPresentation::restore_from_journal(
        wallet,
        &[0x91; 32],
        &record,
    ));
    rejected(PendingPresentation::restore_from_journal(
        wallet, operation, b"\xff",
    ));
    let mut operation_only = PresentationReconciliationRecord::default();
    operation_only.operation_id = operation.to_vec().into();
    let repeated_operation = encode_presentation_reconciliation_record(&operation_only)
        .map_err(|_| TestError::Disposition)?;
    let mut ambiguous = Zeroizing::new(record.to_vec());
    ambiguous.extend_from_slice(&repeated_operation);
    rejected(PendingPresentation::restore_from_journal(
        wallet, operation, &ambiguous,
    ));
    let mutations: [fn(&mut PresentationReconciliationRecord); 5] = [
        |record: &mut PresentationReconciliationRecord| {
            record.execution_generation.clear();
        },
        |record| record.input_commitment.as_mut_slice().fill(0),
        |record| record.response_uri.clear(),
        |record| record.audit_entry.get_or_insert_default().id = "different-audit".into(),
        |record| record.audit_entry.get_or_insert_default().sequence = 1,
    ];
    for mutate in mutations {
        let mut decoded = decode_presentation_reconciliation_record(&record)
            .map_err(|_| TestError::Disposition)?;
        mutate(&mut decoded);
        let malformed = encode_presentation_reconciliation_record(&decoded)
            .map_err(|_| TestError::Disposition)?;
        rejected(PendingPresentation::restore_from_journal(
            wallet, operation, &malformed,
        ));
    }
    Ok(())
}

#[test]
fn failure_to_record_the_journal_prevents_transport() -> Result<(), TestError> {
    let state = tempfile::tempdir()?;
    let fixture = Fixture::new(state.path(), "https://verifier.example")?;
    let pending = fixture.pending()?;
    durable_create(&fixture.root, JOURNAL, b"conflicting record")?;
    let clock = Clock(Cell::new(time(3)?));
    let transport_called = Cell::new(false);
    let result = dispatch_and_record(
        pending,
        PresentationReservation::Recoverable(&fixture),
        &clock,
        time(1)?..time(10)?,
        |_, _| Ok(None),
        |_, _| {
            transport_called.set(true);
            Err::<(), _>(PresentationExecutionError::new(Reason::TransportUncertain))
        },
    );
    assert!(matches!(result, Err(error) if error.reason == Reason::ReconciliationJournalRejected));
    assert!(!transport_called.get());
    assert!(!state.path().join(FINISHED).exists());
    assert_eq!(
        std::fs::read(fixture.root.join(JOURNAL))?,
        b"conflicting record"
    );
    Ok(())
}

#[test]
fn journal_commit_cannot_extend_consent_or_accept_a_rolled_back_clock() -> Result<(), TestError> {
    struct ClockDuringCommit<'a> {
        journal_path: &'a Path,
        started_at: reallyme_wallet_types::UnixTimestamp,
        after_commit: reallyme_wallet_types::UnixTimestamp,
    }

    impl TrustedConsentClock for ClockDuringCommit<'_> {
        fn now(&self) -> reallyme_wallet_types::UnixTimestamp {
            if self.journal_path.is_file() {
                self.after_commit
            } else {
                self.started_at
            }
        }
    }

    for after_commit in [time(2)?, time(10)?] {
        let state = tempfile::tempdir()?;
        let fixture = Fixture::new(state.path(), "https://verifier.example")?;
        let journal_path = state.path().join(JOURNAL);
        let clock = ClockDuringCommit {
            journal_path: &journal_path,
            started_at: time(3)?,
            after_commit,
        };
        let transport_called = Cell::new(false);
        let result = dispatch_and_record(
            fixture.pending()?,
            PresentationReservation::Recoverable(&fixture),
            &clock,
            time(1)?..time(10)?,
            |_, _| Ok(None),
            |_, _| {
                transport_called.set(true);
                Ok(())
            },
        );
        assert!(
            matches!(result, Err(error) if error.reason == Reason::Flow(crate::FlowErrorReason::PresentationConsentExpired))
        );
        assert!(state.path().join(JOURNAL).is_file());
        assert!(state.path().join(FINISHED).is_file());
        assert!(!transport_called.get());
    }
    Ok(())
}

struct ChildHost(Child);

impl ChildHost {
    fn start(root: &Path, origin: &str, stage: &str) -> io::Result<Self> {
        let (_, module) = module_path!()
            .split_once("::")
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        Command::new(std::env::current_exe()?)
            .args(["--exact", &format!("{module}::child_host")])
            .env(CHILD_STAGE, stage)
            .env(CHILD_STATE, root)
            .env(CHILD_ORIGIN, origin)
            .spawn()
            .map(Self)
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        let start = std::time::Instant::now();
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(status);
            }
            if start.elapsed() >= TIMEOUT {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

impl Drop for ChildHost {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

// Independent process instances share only these durability fixtures. The
// production host must supply its own authenticated journal and atomic stores.
struct Fixture {
    root: PathBuf,
    endpoint: Zeroizing<String>,
    authorization: WalletExecutionAuthorization,
}

impl Fixture {
    fn new(root: &Path, origin: &str) -> PresentationExecutionResult<Self> {
        let endpoint = Zeroizing::new(format!("{origin}/submit"));
        let base = super::authorization(1)?;
        let input = wallet_execution_input_commitment(&[&[0x19; 32], endpoint.as_bytes(), BODY])
            .map_err(|_| refused())?;
        let authorization = WalletExecutionAuthorization::new(
            base.wallet().clone(),
            base.generation(),
            base.kind(),
            *base.operation_id(),
            input,
        )
        .map_err(|_| refused())?;
        Ok(Self {
            root: root.to_owned(),
            endpoint,
            authorization,
        })
    }

    fn pending(&self) -> PresentationExecutionResult<PendingPresentation> {
        let mut entry = audit_entry()?;
        let auth = &self.authorization;
        entry.id = presentation_audit_id(auth.wallet(), auth.operation_id())?;
        Ok(PendingPresentation {
            entry,
            endpoint: self.endpoint.clone(),
            authorization: WalletExecutionAuthorization::new(
                auth.wallet().clone(),
                auth.generation(),
                auth.kind(),
                *auth.operation_id(),
                *auth.input_commitment(),
            )
            .map_err(|_| refused())?,
        })
    }

    fn reservation(&self) -> Result<[u8; 32], WalletExecutionError> {
        let auth = &self.authorization;
        wallet_execution_input_commitment(&[
            auth.wallet().as_str().as_bytes(),
            auth.generation().as_bytes(),
            auth.operation_id(),
            auth.input_commitment(),
        ])
    }

    fn require_authorization(
        &self,
        auth: &WalletExecutionAuthorization,
    ) -> Result<(), WalletExecutionError> {
        if auth != &self.authorization {
            return Err(WalletExecutionError::new(
                WalletExecutionErrorReason::InvalidBinding,
            ));
        }
        Ok(())
    }

    fn audit(&self) -> StorageResult<Option<TransactionLogEntry>> {
        match std::fs::read(self.root.join(AUDIT)) {
            Ok(bytes) => decode_transaction_log_entry(&Zeroizing::new(bytes))
                .map(Some)
                .map_err(|_| StorageError::new(StorageErrorReason::ReadRejected)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(StorageError::new(StorageErrorReason::ReadRejected)),
        }
    }
}

impl WalletExecutionFence for Fixture {
    fn execution_generation(
        &self,
        wallet: &NonEmptyIdentifier,
        kind: reallyme_wallet_lifecycle::WalletExecutionKind,
    ) -> Result<reallyme_wallet_lifecycle::WalletExecutionGeneration, WalletExecutionError> {
        if wallet != self.authorization.wallet() || kind != self.authorization.kind() {
            return Err(WalletExecutionError::new(
                WalletExecutionErrorReason::InvalidBinding,
            ));
        }
        Ok(self.authorization.generation())
    }

    fn reserve_execution(
        &self,
        _: &WalletExecutionAuthorization,
    ) -> Result<(), WalletExecutionError> {
        Err(WalletExecutionError::new(
            WalletExecutionErrorReason::Unavailable,
        ))
    }

    fn finish_execution(
        &self,
        auth: &WalletExecutionAuthorization,
    ) -> Result<(), WalletExecutionError> {
        self.require_authorization(auth)?;
        let unavailable = |_| WalletExecutionError::new(WalletExecutionErrorReason::Unavailable);
        let expected = self.reservation()?;
        let journal = Zeroizing::new(std::fs::read(self.root.join(JOURNAL)).map_err(unavailable)?);
        let pending =
            PendingPresentation::restore_from_journal(auth.wallet(), auth.operation_id(), &journal)
                .map_err(|_| {
                    WalletExecutionError::new(WalletExecutionErrorReason::InvalidBinding)
                })?;
        if pending.authorization != *auth {
            return Err(WalletExecutionError::new(
                WalletExecutionErrorReason::InvalidBinding,
            ));
        }
        match durable_create(&self.root, FINISHED, &expected) {
            Ok(()) => Ok(()),
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists
                    && std::fs::read(self.root.join(FINISHED)).map_err(unavailable)?
                        == expected =>
            {
                Ok(())
            }
            Err(error) => Err(unavailable(error)),
        }
    }
}

impl PresentationReconciliationJournal for Fixture {
    fn reserve_before_dispatch(
        &self,
        auth: &WalletExecutionAuthorization,
        record: &[u8],
    ) -> Result<(), WalletExecutionError> {
        let unavailable = |_| WalletExecutionError::new(WalletExecutionErrorReason::Unavailable);
        self.require_authorization(auth)?;
        // This fixture models the reservation and its recovery record as one
        // create-only file. Publish it only after the entire record is durable.
        let mut pending = tempfile::NamedTempFile::new_in(&self.root).map_err(unavailable)?;
        pending.write_all(record).map_err(unavailable)?;
        pending.as_file().sync_all().map_err(unavailable)?;
        pending
            .persist_noclobber(self.root.join(JOURNAL))
            .map_err(|error| unavailable(error.error))?;
        std::fs::File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(unavailable)
    }
}

impl TransactionLogStore for Fixture {
    fn transaction_log_head(&self) -> StorageResult<(u64, [u8; 32])> {
        Ok(self
            .audit()?
            .map_or((0, [0; 32]), |entry| (entry.sequence, entry.entry_hash)))
    }

    fn append_transaction_log_entry(&mut self, entry: TransactionLogEntry) -> StorageResult<()> {
        let rejected = || StorageError::new(StorageErrorReason::WriteRejected);
        let bytes = encode_transaction_log_entry(&entry).map_err(|_| rejected())?;
        durable_create(&self.root, AUDIT, &bytes).map_err(|_| rejected())
    }

    fn get_transaction_log_entry(
        &self,
        id: &TransactionLogEntryId,
    ) -> StorageResult<TransactionLogEntry> {
        self.audit()?
            .filter(|entry| &entry.id == id)
            .ok_or_else(|| StorageError::new(StorageErrorReason::RecordNotFound))
    }
}

fn durable_create(root: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join(name))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::File::open(root)?.sync_all()
}
