// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_csprng::OsSecureRandom;
use reallyme_wallet_log::{chain_history_record, HistoryError};
use reallyme_wallet_proto::SecretBytes;
use reallyme_wallet_proto_codec::{
    decode::decode_wallet_provider_request,
    encode::encode_wallet_provider_response,
    policy_records::activity::{
        decode_read_wallet_activity_response, encode_read_wallet_activity_request,
        encode_wallet_activity_record,
    },
    ProtoError,
};
use reallyme_wallet_types::{
    HistoryFailureReason, HistoryOutcome, HistoryPurpose, TransactionHistoryRecord,
    TransactionLogEntryId, UnixTimestamp, WalletTypesError,
};
use thiserror::Error;

use super::{
    pb, Arc, NonEmptyIdentifier, ProviderExecutorId, ProviderInvocationMode, ProviderResult,
    Request, WalletActivityCursorKey, WalletActivityError, WalletActivityExecutor,
};
use crate::{
    build_provider_descriptor, build_wallet_activity_provider_descriptor, ProviderContractError,
    ProviderContractErrorReason,
};
use pb::{
    read_wallet_activity_response::Outcome, WalletActivityErrorReason as Reason,
    WalletActivityView as View,
};

const WALLET: &str = "activity-wallet";
const HOLDER: &str = "activity-holder";

#[derive(Debug, Error)]
enum TestError {
    #[error("protobuf")]
    Proto(#[from] ProtoError),
    #[error("provider")]
    Provider(#[from] ProviderContractError),
    #[error("activity")]
    Activity(#[from] WalletActivityError),
    #[error("types")]
    Types(#[from] WalletTypesError),
    #[error("history")]
    History(#[from] HistoryError),
    #[error("fixture")]
    Fixture,
}

struct Journal {
    origin: (u64, [u8; 32]),
    records: Vec<TransactionHistoryRecord>,
}

impl Journal {
    fn new(origin: (u64, [u8; 32])) -> Self {
        Self {
            origin,
            records: Vec::new(),
        }
    }

    fn head(&self) -> (u64, [u8; 32]) {
        self.records
            .last()
            .map_or(self.origin, |record| (record.sequence, record.entry_hash))
    }

    fn append(&mut self, name: &str, purpose: HistoryPurpose) -> Result<(), TestError> {
        let record = TransactionHistoryRecord {
            id: TransactionLogEntryId::try_from(name)?,
            purpose,
            outcome: HistoryOutcome::Completed,
            reason: HistoryFailureReason::None,
            relying_party_id: (purpose == HistoryPurpose::Presentation)
                .then(|| NonEmptyIdentifier::try_from("https://verifier.example"))
                .transpose()?,
            requested: Vec::new(),
            presented: Vec::new(),
            credential_ids: Vec::new(),
            consent_digest: (purpose == HistoryPurpose::Presentation).then_some([7; 32]),
            operation_id: NonEmptyIdentifier::try_from(name)?,
            occurred_at: UnixTimestamp::from_seconds(15)?,
            sequence: 0,
            previous_hash: [0; 32],
            entry_hash: [0; 32],
        };
        self.records
            .push(chain_history_record(record, self.head())?);
        Ok(())
    }

    fn read(
        &self,
        request: &pb::ReadWalletActivityProviderRequest,
    ) -> Result<pb::ReadWalletActivityProviderResponse, TestError> {
        assert_eq!(request.wallet_instance_id.as_str(), WALLET);
        assert_eq!(request.holder_key_handle_id.as_str(), HOLDER);
        assert_eq!(request.grant_scope.as_slice(), &[4; 32]);
        let (snapshot, after) = match (request.snapshot.as_option(), request.after.as_option()) {
            (None, None) => (
                pb::WalletActivitySnapshot {
                    origin: Some(position(self.origin)).into(),
                    head: Some(position(self.head())).into(),
                },
                self.origin.0,
            ),
            (Some(snapshot), Some(after)) => {
                assert_eq!(snapshot.origin.as_option(), Some(&position(self.origin)));
                let head = snapshot.head.as_option().ok_or(TestError::Fixture)?;
                assert!(self
                    .records
                    .iter()
                    .any(|record| record.sequence == head.sequence
                        && record.entry_hash == head.entry_hash.as_slice()));
                let authenticated = self
                    .records
                    .iter()
                    .find(|record| record.sequence == after.sequence)
                    .ok_or(TestError::Fixture)?;
                assert_eq!(
                    authenticated.entry_hash.as_slice(),
                    after.entry_hash.as_slice()
                );
                (snapshot.clone(), after.sequence)
            }
            _ => return Err(TestError::Fixture),
        };
        let through = snapshot
            .head
            .as_option()
            .ok_or(TestError::Fixture)?
            .sequence;
        let count = usize::try_from(request.page_size).map_err(|_| TestError::Fixture)?;
        let records = self
            .records
            .iter()
            .filter(|record| after < record.sequence && record.sequence <= through)
            .take(count)
            .map(encode_wallet_activity_record)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(pb::ReadWalletActivityProviderResponse {
            authorization: Some(grant(
                WALLET,
                HOLDER,
                request.view.as_known().ok_or(TestError::Fixture)?,
                21,
            ))
            .into(),
            snapshot: Some(snapshot).into(),
            records: records.into(),
        })
    }
}

fn position((sequence, entry_hash): (u64, [u8; 32])) -> pb::WalletActivityPosition {
    pb::WalletActivityPosition {
        sequence,
        entry_hash: entry_hash.to_vec().into(),
    }
}

fn grant(wallet: &str, holder: &str, view: View, at: i64) -> pb::WalletActivityAuthorization {
    let lifecycle = pb::WalletLifecycleRecord::default()
        .with_wallet_instance_id(wallet)
        .with_state(pb::WalletLifecycleState::Active)
        .with_updated_at(pb::UnixTimestamp { seconds: 19 })
        .with_last_event(pb::WalletLifecycleEvent::CompleteProvisioning)
        .with_last_evidence(
            pb::WalletLifecycleEvidenceRecord::default()
                .with_id("activity-evidence")
                .with_wallet_instance_id(wallet)
                .with_kind(pb::WalletLifecycleEvidenceKind::Provisioning)
                .with_event(pb::WalletLifecycleEvent::CompleteProvisioning)
                .with_occurred_at(pb::UnixTimestamp { seconds: 19 })
                .with_authority_id("activity-authority")
                .with_evidence_ref("activity-reference")
                .with_evidence_digest(vec![5; 32]),
        );
    pb::WalletActivityAuthorization {
        lifecycle: Some(lifecycle).into(),
        holder_key_handle_id: holder.into(),
        grant_scope: vec![4; 32].into(),
        observed_at: Some(pb::UnixTimestamp { seconds: at }).into(),
        valid_until: Some(pb::UnixTimestamp { seconds: 900 }).into(),
        view: view.into(),
    }
}

fn key() -> Result<Arc<WalletActivityCursorKey>, TestError> {
    Ok(Arc::new(WalletActivityCursorKey::new(
        Box::new([1; 32]).into(),
    )?))
}

fn executor(
    id: u64,
    key: &Arc<WalletActivityCursorKey>,
    view: View,
    page_size: u32,
    cursor: SecretBytes,
) -> Result<WalletActivityExecutor, TestError> {
    let mode = ProviderInvocationMode::SynchronousNative;
    let descriptor = build_wallet_activity_provider_descriptor(mode);
    let wire = encode_read_wallet_activity_request(&pb::ReadWalletActivityRequest {
        view: view.into(),
        page_size,
        cursor,
    })?;
    Ok(WalletActivityExecutor::new_with_invocation_mode(
        &descriptor,
        mode,
        ProviderExecutorId::new(id)?,
        NonEmptyIdentifier::try_from(WALLET)?,
        Arc::clone(key),
        &wire,
    )?)
}

fn request(executor: &WalletActivityExecutor) -> Result<pb::WalletProviderRequest, TestError> {
    Ok(decode_wallet_provider_request(
        executor.provider_request().ok_or(TestError::Fixture)?,
    )?)
}

fn answer(
    executor: &mut WalletActivityExecutor,
    header: &pb::WalletProviderRequest,
    result: ProviderResult,
) -> Result<(), TestError> {
    let wire = encode_wallet_provider_response(&pb::WalletProviderResponse {
        contract_version: header.contract_version,
        executor_id: header.executor_id,
        request_id: header.request_id,
        outcome: Some(
            pb::WalletProviderResult {
                result: Some(result),
            }
            .into(),
        ),
    })?;
    executor.provide_response(&wire, &mut OsSecureRandom)?;
    Ok(())
}

fn authorize(
    executor: &mut WalletActivityExecutor,
    wallet: &str,
    holder: &str,
    at: i64,
) -> Result<(), TestError> {
    let request = request(executor)?;
    let Some(Request::AuthorizeWalletActivity(query)) = request.request.as_ref() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(query.wallet_instance_id.as_str(), WALLET);
    let view = query.view.as_known().ok_or(TestError::Fixture)?;
    answer(
        executor,
        &request,
        pb::AuthorizeWalletActivityProviderResponse {
            authorization: Some(grant(wallet, holder, view, at)).into(),
        }
        .into(),
    )
}

fn complete(
    executor: &mut WalletActivityExecutor,
    journal: &Journal,
    change: impl FnOnce(&mut pb::ReadWalletActivityProviderResponse),
) -> Result<Outcome, TestError> {
    let request = request(executor)?;
    let Some(Request::ReadWalletActivity(query)) = request.request.as_ref() else {
        return Err(TestError::Fixture);
    };
    let mut page = journal.read(query)?;
    change(&mut page);
    answer(executor, &request, page.into())?;
    outcome(executor)
}

fn outcome(executor: &mut WalletActivityExecutor) -> Result<Outcome, TestError> {
    assert!(executor.provider_request().is_none());
    let bytes = executor.take_response().ok_or(TestError::Fixture)?;
    assert!(executor.take_response().is_none());
    decode_read_wallet_activity_response(&bytes)?
        .outcome
        .take()
        .ok_or(TestError::Fixture)
}

fn page(mut outcome: Outcome) -> Result<pb::WalletActivityPage, TestError> {
    let Outcome::Page(page) = &mut outcome else {
        return Err(TestError::Fixture);
    };
    Ok(core::mem::take(page.as_mut()))
}

fn assert_failure(outcome: Outcome, expected: Reason) {
    assert!(matches!(outcome, Outcome::Error(reason) if reason.as_known() == Some(expected)));
}

#[test]
fn activity_export_pins_the_verified_head_and_migration_origin_across_appends(
) -> Result<(), TestError> {
    let mut journal = Journal::new((5, [5; 32]));
    journal.append("issuance", HistoryPurpose::Issuance)?;
    journal.append("deletion", HistoryPurpose::Deletion)?;
    journal.append("presentation", HistoryPurpose::Presentation)?;
    let key = key()?;
    let mut first = executor(1, &key, View::Export, 2, SecretBytes::default())?;
    authorize(&mut first, WALLET, HOLDER, 20)?;
    let mut first = page(complete(&mut first, &journal, |_| {})?)?;
    assert_eq!(
        first
            .records
            .iter()
            .map(|row| row.sequence)
            .collect::<Vec<_>>(),
        [6, 7]
    );
    let pinned = first.snapshot.as_option().ok_or(TestError::Fixture)?;
    assert_eq!(pinned.origin.as_option(), Some(&position(journal.origin)));
    assert_eq!(pinned.head.as_option(), Some(&position(journal.head())));
    let cursor = core::mem::take(&mut first.next_cursor);
    assert!(!cursor.is_empty());
    journal.append("later", HistoryPurpose::Issuance)?;

    let mut second = executor(2, &key, View::Export, 2, cursor)?;
    authorize(&mut second, WALLET, HOLDER, 20)?;
    let second = page(complete(&mut second, &journal, |_| {})?)?;
    assert_eq!(
        second
            .records
            .iter()
            .map(|row| row.id.as_str())
            .collect::<Vec<_>>(),
        ["presentation"]
    );
    assert_eq!(second.snapshot, first.snapshot);
    assert!(second.next_cursor.is_empty());

    let mut fresh = executor(3, &key, View::Export, 4, SecretBytes::default())?;
    authorize(&mut fresh, WALLET, HOLDER, 20)?;
    let fresh = page(complete(&mut fresh, &journal, |_| {})?)?;
    assert_eq!(
        fresh
            .snapshot
            .as_option()
            .and_then(|snapshot| snapshot.head.as_option()),
        Some(&position(journal.head()))
    );
    assert_eq!(
        fresh.records.last().map(|row| row.id.as_str()),
        Some("later")
    );
    Ok(())
}

#[test]
fn activity_views_verify_even_the_records_omitted_from_the_projection() -> Result<(), TestError> {
    let mut journal = Journal::new((0, [0; 32]));
    journal.append("issuance", HistoryPurpose::Issuance)?;
    journal.append("presentation", HistoryPurpose::Presentation)?;
    let key = key()?;
    let mut first = executor(1, &key, View::Presentation, 1, SecretBytes::default())?;
    authorize(&mut first, WALLET, HOLDER, 20)?;
    let visible = page(complete(&mut first, &journal, |_| {})?)?;
    assert!(visible.records.is_empty());
    assert_eq!(
        visible
            .verified_through
            .as_option()
            .map(|position| position.sequence),
        Some(1)
    );
    let mut second = executor(2, &key, View::Presentation, 1, visible.next_cursor.clone())?;
    authorize(&mut second, WALLET, HOLDER, 20)?;
    let visible = page(complete(&mut second, &journal, |_| {})?)?;
    assert_eq!(
        visible
            .records
            .iter()
            .map(|row| row.id.as_str())
            .collect::<Vec<_>>(),
        ["presentation"]
    );

    let mut bad_chain = executor(3, &key, View::Presentation, 2, SecretBytes::default())?;
    authorize(&mut bad_chain, WALLET, HOLDER, 20)?;
    let bad = complete(&mut bad_chain, &journal, |response| {
        if let Some(omitted) = response.records.get_mut(0) {
            omitted.entry_hash = vec![8; 32].into();
        }
    })?;
    assert_failure(bad, Reason::InvalidChain);

    let mut issuance = executor(4, &key, View::Issuance, 2, SecretBytes::default())?;
    authorize(&mut issuance, WALLET, HOLDER, 20)?;
    let visible = page(complete(&mut issuance, &journal, |_| {})?)?;
    assert_eq!(
        visible
            .records
            .iter()
            .map(|row| row.id.as_str())
            .collect::<Vec<_>>(),
        ["issuance"]
    );
    assert!(visible.next_cursor.is_empty());
    Ok(())
}

#[test]
fn activity_authority_and_continuations_fail_closed_on_binding_changes() -> Result<(), TestError> {
    let mut journal = Journal::new((0, [0; 32]));
    journal.append("first", HistoryPurpose::Issuance)?;
    journal.append("second", HistoryPurpose::Issuance)?;
    let key = key()?;
    let fresh = SecretBytes::default();
    let mut foreign = executor(1, &key, View::All, 1, fresh.clone())?;
    authorize(&mut foreign, "foreign-wallet", HOLDER, 20)?;
    assert_failure(outcome(&mut foreign)?, Reason::AuthorizationDenied);

    let mut export = executor(10, &key, View::Export, 1, fresh.clone())?;
    let export_request = request(&export)?;
    answer(
        &mut export,
        &export_request,
        pb::AuthorizeWalletActivityProviderResponse {
            authorization: Some(grant(WALLET, HOLDER, View::All, 20)).into(),
        }
        .into(),
    )?;
    assert_failure(outcome(&mut export)?, Reason::AuthorizationDenied);

    let mut first = executor(2, &key, View::All, 1, fresh.clone())?;
    authorize(&mut first, WALLET, HOLDER, 20)?;
    let cursor = page(complete(&mut first, &journal, |_| {})?)?
        .next_cursor
        .clone();
    let mut modified = cursor.as_slice().to_vec();
    *modified.last_mut().ok_or(TestError::Fixture)? ^= 1;
    let mut tampered = executor(9, &key, View::All, 1, modified.into())?;
    authorize(&mut tampered, WALLET, HOLDER, 20)?;
    assert_failure(outcome(&mut tampered)?, Reason::InvalidCursor);
    for (id, view, size, holder) in [
        (3, View::Export, 1, HOLDER),
        (4, View::All, 2, HOLDER),
        (5, View::All, 1, "different-holder"),
    ] {
        let mut different = executor(id, &key, view, size, cursor.clone())?;
        authorize(&mut different, WALLET, holder, 20)?;
        assert_failure(outcome(&mut different)?, Reason::InvalidCursor);
    }
    let mut revoked = executor(6, &key, View::All, 1, fresh)?;
    authorize(&mut revoked, WALLET, HOLDER, 20)?;
    let response = complete(&mut revoked, &journal, |response| {
        response.authorization = Some(grant(WALLET, "different-holder", View::All, 21)).into();
    })?;
    assert_failure(response, Reason::AuthorizationDenied);

    let mut regranted = executor(11, &key, View::All, 1, SecretBytes::default())?;
    authorize(&mut regranted, WALLET, HOLDER, 20)?;
    let response = complete(&mut regranted, &journal, |response| {
        response.authorization =
            Some(grant(WALLET, HOLDER, View::All, 21).with_grant_scope(vec![5; 32])).into();
    })?;
    assert_failure(response, Reason::AuthorizationDenied);

    let mut expired = executor(7, &key, View::All, 1, cursor.clone())?;
    authorize(&mut expired, WALLET, HOLDER, 320)?;
    assert_failure(outcome(&mut expired)?, Reason::CursorExpired);

    let mut rollback = executor(8, &key, View::All, 1, cursor)?;
    authorize(&mut rollback, WALLET, HOLDER, 20)?;
    let response = complete(&mut rollback, &journal, |response| {
        response.snapshot = Some(pb::WalletActivitySnapshot::default()).into();
    })?;
    assert_failure(response, Reason::SnapshotUnavailable);
    Ok(())
}

#[test]
fn activity_provider_requires_opt_in_and_correlated_turns() -> Result<(), TestError> {
    let mode = ProviderInvocationMode::AsynchronousHost;
    let wire = encode_read_wallet_activity_request(&pb::ReadWalletActivityRequest {
        view: View::All.into(),
        page_size: 1,
        cursor: SecretBytes::default(),
    })?;
    let key = key()?;
    assert!(
        matches!(WalletActivityExecutor::new(&build_provider_descriptor(mode), ProviderExecutorId::new(1)?, NonEmptyIdentifier::try_from(WALLET)?, Arc::clone(&key), &wire),
        Err(error) if error.reason == ProviderContractErrorReason::CapabilityMissing)
    );
    let mut exec = WalletActivityExecutor::new(
        &build_wallet_activity_provider_descriptor(mode),
        ProviderExecutorId::new(2)?,
        NonEmptyIdentifier::try_from(WALLET)?,
        key,
        &wire,
    )?;
    let pending = request(&exec)?;
    let mut stale = pending.clone();
    stale.executor_id = 3;
    assert!(
        matches!(answer(&mut exec, &stale, pb::AuthorizeWalletActivityProviderResponse::default().into()),
        Err(TestError::Provider(error)) if error.reason == ProviderContractErrorReason::ResponseExecutorMismatch)
    );
    assert_eq!(request(&exec)?, pending);
    authorize(&mut exec, WALLET, HOLDER, 20)?;
    let empty = page(complete(&mut exec, &Journal::new((0, [0; 32])), |_| {})?)?;
    assert!(empty.records.is_empty());
    assert!(empty.next_cursor.is_empty());
    Ok(())
}
