// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{active_backend, id, timestamp_at, MemoryBackend, TestError};
use crate::{
    CredentialInventoryAuthorization, CredentialInventoryCursorKey, CredentialInventoryListError,
    CredentialInventoryListErrorReason as Reason, CredentialInventoryListProvider,
    WalletCoreRuntime,
};
use buffa::Message;
use crypto_core::{CryptoError, RngOutputKind};
use crypto_csprng::SecureRandom;
use reallyme_wallet_proto::{generated::proto::reallyme::wallet::v1 as pb, SecretBytes};
use reallyme_wallet_proto_codec::{
    convert::credential_format_to_proto,
    credential_inventory_list::{
        decode_list_credential_summaries_response, encode_list_credential_summaries_request,
        MAX_CREDENTIAL_INVENTORY_CURSOR_BYTES, MAX_CREDENTIAL_INVENTORY_PAGE_SIZE,
    },
    ProtoErrorReason,
};
use reallyme_wallet_storage::{
    CredentialInventoryListPage, CredentialInventoryListRow, CredentialInventoryPageQuery,
    CredentialInventoryPageStore, CredentialInventoryStorageProfile, CredentialInventoryStore,
    StorageError, StorageErrorReason, StorageResult,
};
use reallyme_wallet_types::{
    CredentialFormat, CredentialInventoryExpiryWindow, CredentialRecord, CredentialRecordId,
    CredentialStatus, KeyHandleId, NonEmptyIdentifier, RecordRevision, UnixTimestamp, Versioned,
};
use secrecy::SecretBox;
use zeroize::Zeroizing;

use pb::list_credential_summaries_response::Outcome;
use pb::CredentialInventoryListErrorReason as WireReason;

#[derive(Clone, Copy, Default)]
enum ReadBehavior {
    #[default]
    Correct,
    Unavailable,
    UnsupportedQuery,
    WrongHolder,
    Duplicate,
    Oversized,
    Tombstone,
    WrongStatus,
    WrongExpiry,
    WrongFormat,
    VacantContinuation,
}

struct Inventory {
    wallet: NonEmptyIdentifier,
    holder: KeyHandleId,
    scope: u8,
    next_scope: Option<u8>,
    deadline: UnixTimestamp,
    authorization_checks: usize,
    deny: bool,
    reads: usize,
    generation: RecordRevision,
    behavior: ReadBehavior,
    profile: CredentialInventoryStorageProfile,
    populate_maximum: bool,
    nonce: u8,
    deny_random: bool,
}

impl Inventory {
    fn new() -> Result<Self, TestError> {
        Ok(Self {
            wallet: id("wallet-unit-1")?,
            holder: KeyHandleId::new("holder-1".into())?,
            scope: 1,
            next_scope: None,
            deadline: timestamp_at(1000)?,
            authorization_checks: 0,
            deny: false,
            reads: 0,
            generation: RecordRevision::new(1),
            behavior: ReadBehavior::Correct,
            profile: CredentialInventoryStorageProfile::FullRecordLocalV1,
            populate_maximum: false,
            nonce: 0,
            deny_random: false,
        })
    }
}

impl CredentialInventoryListProvider for Inventory {
    fn authorize_inventory_list(
        &mut self,
        _wallet: &NonEmptyIdentifier,
        _now: UnixTimestamp,
    ) -> Result<CredentialInventoryAuthorization, CredentialInventoryListError> {
        self.authorization_checks += 1;
        if self.deny {
            return Err(CredentialInventoryListError {
                reason: Reason::AuthorizationDenied,
            });
        }
        let scope = if self.authorization_checks > 1 {
            self.next_scope.unwrap_or(self.scope)
        } else {
            self.scope
        };
        CredentialInventoryAuthorization::new(
            self.holder.clone(),
            Zeroizing::new([scope; 32]),
            self.deadline,
        )
    }

    fn inventory(&mut self) -> &mut dyn CredentialInventoryPageStore {
        self
    }

    fn cursor_random(&mut self) -> &mut dyn SecureRandom {
        self
    }
}

impl SecureRandom for Inventory {
    fn fill_secure(&mut self, output: &mut [u8], _: RngOutputKind) -> Result<(), CryptoError> {
        if self.deny_random {
            return Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE);
        }
        self.nonce = self
            .nonce
            .checked_add(1)
            .ok_or(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)?;
        output.fill(self.nonce);
        Ok(())
    }
}

impl CredentialInventoryStore for Inventory {
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier {
        &self.wallet
    }

    fn storage_profile(&self) -> CredentialInventoryStorageProfile {
        self.profile
    }

    fn create_credential_record(&mut self, _: &CredentialRecord) -> StorageResult<RecordRevision> {
        Err(StorageError::new(StorageErrorReason::WriteRejected))
    }

    fn get_credential_record(
        &self,
        _: &CredentialRecordId,
    ) -> StorageResult<Versioned<CredentialRecord>> {
        Err(StorageError::new(StorageErrorReason::ReadRejected))
    }

    fn compare_and_swap_credential_record(
        &mut self,
        _: RecordRevision,
        _: &CredentialRecord,
    ) -> StorageResult<RecordRevision> {
        Err(StorageError::new(StorageErrorReason::WriteRejected))
    }

    fn delete_credential_record(
        &mut self,
        _: &CredentialRecordId,
        _: RecordRevision,
    ) -> StorageResult<()> {
        Err(StorageError::new(StorageErrorReason::DeleteRejected))
    }
}

impl CredentialInventoryPageStore for Inventory {
    fn read_credential_inventory_page(
        &mut self,
        query: &CredentialInventoryPageQuery<'_>,
    ) -> StorageResult<CredentialInventoryListPage> {
        self.read_fixture_page(query, false, None)
    }

    fn read_revoked_credential_inventory_page(
        &mut self,
        query: &CredentialInventoryPageQuery<'_>,
    ) -> StorageResult<CredentialInventoryListPage> {
        if matches!(self.behavior, ReadBehavior::UnsupportedQuery) {
            return Err(StorageError::new(StorageErrorReason::UnsupportedQuery));
        }
        self.read_fixture_page(query, true, None)
    }

    fn read_credential_inventory_page_in_expiry_window(
        &mut self,
        query: &CredentialInventoryPageQuery<'_>,
        expiry_window: CredentialInventoryExpiryWindow,
        revoked_only: bool,
    ) -> StorageResult<CredentialInventoryListPage> {
        self.read_fixture_page(query, revoked_only, Some(expiry_window))
    }
}

impl Inventory {
    fn read_fixture_page(
        &mut self,
        query: &CredentialInventoryPageQuery<'_>,
        revoked_only: bool,
        expiry_window: Option<CredentialInventoryExpiryWindow>,
    ) -> StorageResult<CredentialInventoryListPage> {
        self.reads += 1;
        if matches!(self.behavior, ReadBehavior::Unavailable) {
            return Err(StorageError::new(StorageErrorReason::ReadRejected));
        }
        if query
            .generation
            .is_some_and(|generation| generation != self.generation)
        {
            return Err(StorageError::new(StorageErrorReason::RevisionConflict));
        }
        let mut rows = Vec::new();
        let limit = usize::from(query.limit.get());
        let mut has_more = false;
        let fixtures = [
            (
                "cred-01".to_owned(),
                CredentialFormat::SdJwtVc,
                "holder-1",
                CredentialStatus::Active,
                None,
            ),
            (
                "cred-02".to_owned(),
                CredentialFormat::Mdoc,
                "holder-2",
                CredentialStatus::Revoked,
                Some(25),
            ),
            (
                "cred-03".to_owned(),
                CredentialFormat::SdJwtVc,
                "holder-1",
                CredentialStatus::Revoked,
                Some(30),
            ),
            (
                "cred-04".to_owned(),
                CredentialFormat::Mdoc,
                "holder-1",
                CredentialStatus::Revoked,
                Some(40),
            ),
        ];
        let records = if self.populate_maximum {
            (0..=MAX_CREDENTIAL_INVENTORY_PAGE_SIZE)
                .map(|index| {
                    (
                        format!("{index:04}{}", "x".repeat(252)),
                        CredentialFormat::SdJwtVc,
                        "holder-1",
                        CredentialStatus::Active,
                        None,
                    )
                })
                .collect()
        } else {
            fixtures.to_vec()
        };
        for (value, format, holder, status, expiry) in records {
            let id = CredentialRecordId::new(value).map_err(|_| rejected())?;
            let issuer_valid_until = expiry
                .map(UnixTimestamp::from_seconds)
                .transpose()
                .map_err(|_| rejected())?;
            if query.holder.as_str() != holder
                || query.after.is_some_and(|last| last >= &id)
                || query.format.is_some_and(|selected| selected != format)
                || (revoked_only && status != CredentialStatus::Revoked)
                || expiry_window.is_some_and(|window| {
                    issuer_valid_until.is_none_or(|expiry| !window.contains(expiry))
                })
            {
                continue;
            }
            if rows.len() == limit {
                has_more = true;
                break;
            }
            rows.push(CredentialInventoryListRow {
                id,
                holder: KeyHandleId::new(holder.into()).map_err(|_| rejected())?,
                format,
                status,
                received_at: UnixTimestamp::from_seconds(10).map_err(|_| rejected())?,
                issuer_valid_until,
            });
        }
        match self.behavior {
            ReadBehavior::WrongHolder => {
                rows[0].holder = KeyHandleId::new("holder-2".into()).map_err(|_| rejected())?
            }
            ReadBehavior::Duplicate => rows[1].id = rows[0].id.clone(),
            ReadBehavior::Oversized => {
                let first = &rows[0];
                rows.push(CredentialInventoryListRow {
                    id: first.id.clone(),
                    holder: first.holder.clone(),
                    format: first.format,
                    status: first.status,
                    received_at: first.received_at,
                    issuer_valid_until: first.issuer_valid_until,
                });
            }
            ReadBehavior::WrongFormat => rows[0].format = CredentialFormat::DataIntegrity,
            ReadBehavior::Tombstone => rows[0].status = CredentialStatus::Deleted,
            ReadBehavior::WrongStatus => rows[0].status = CredentialStatus::Active,
            ReadBehavior::WrongExpiry => rows[0].issuer_valid_until = None,
            ReadBehavior::VacantContinuation => {
                rows.clear();
                has_more = true;
            }
            ReadBehavior::Correct | ReadBehavior::Unavailable | ReadBehavior::UnsupportedQuery => {}
        }
        Ok(CredentialInventoryListPage {
            generation: self.generation,
            rows,
            has_more,
        })
    }
}

fn rejected() -> StorageError {
    StorageError::new(StorageErrorReason::ReadRejected)
}

fn runtime() -> Result<WalletCoreRuntime<MemoryBackend>, TestError> {
    let mut backend = active_backend()?;
    backend.trusted_now_seconds = Some(20);
    Ok(WalletCoreRuntime::new(backend))
}

fn cursor_key(code: u8) -> Result<CredentialInventoryCursorKey, TestError> {
    CredentialInventoryCursorKey::new(SecretBox::new(Box::new([code; 32])))
        .map_err(|_| TestError::OperationCodec)
}

fn request(
    size: u32,
    cursor: SecretBytes,
    format: Option<CredentialFormat>,
) -> pb::ListCredentialSummariesRequest {
    pb::ListCredentialSummariesRequest {
        page_size: size,
        cursor,
        format: format.map(|f| credential_format_to_proto(f).into()),
        local_status: None,
        expiry_window: Default::default(),
    }
}

fn execute(
    runtime: &mut WalletCoreRuntime<MemoryBackend>,
    provider: &mut Inventory,
    key: &CredentialInventoryCursorKey,
    request: &pb::ListCredentialSummariesRequest,
) -> Result<Outcome, TestError> {
    let bytes =
        encode_list_credential_summaries_request(request).map_err(|_| TestError::OperationCodec)?;
    let response = runtime
        .execute_list_credential_summaries_v1(&bytes, provider, key)
        .map_err(|_| TestError::OperationCodec)?;
    let mut decoded = decode_list_credential_summaries_response(&response)
        .map_err(|_| TestError::OperationCodec)?;
    decoded
        .outcome
        .take()
        .ok_or(TestError::MissingResponseField)
}

fn expect_page(mut outcome: Outcome) -> Result<pb::CredentialInventoryPage, TestError> {
    match &mut outcome {
        Outcome::Page(page) => Ok(core::mem::take(page.as_mut())),
        Outcome::Error(_) => Err(TestError::MissingResponseField),
    }
}

fn assert_failure(outcome: Outcome, expected: WireReason) {
    assert!(matches!(outcome, Outcome::Error(reason) if reason.as_known() == Some(expected)));
}

#[path = "inventory_expiry_tests.rs"]
mod inventory_expiry;

#[test]
fn revoked_inventory_filters_the_snapshot_before_paging_and_binds_the_cursor(
) -> Result<(), TestError> {
    let mut runtime = runtime()?;
    let mut inventory = Inventory::new()?;
    let key = cursor_key(1)?;
    let revoked = pb::CredentialLifecycleStatus::Revoked;
    let initial = request(1, SecretBytes::default(), None).with_local_status(revoked);
    let first = expect_page(execute(&mut runtime, &mut inventory, &key, &initial)?)?;
    assert_eq!(first.summaries.len(), 1);
    assert_eq!(first.summaries[0].credential_id.as_str(), "cred-03");
    assert_eq!(first.summaries[0].status.as_known(), Some(revoked));
    assert!(!first.next_cursor.is_empty());

    let unfiltered = request(1, first.next_cursor.clone(), None);
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &unfiltered)?,
        WireReason::InvalidCursor,
    );
    assert_eq!(inventory.reads, 1);
    let continuation = unfiltered.with_local_status(revoked);
    let last = expect_page(execute(&mut runtime, &mut inventory, &key, &continuation)?)?;
    assert_eq!(last.summaries.len(), 1);
    assert_eq!(last.summaries[0].credential_id.as_str(), "cred-04");
    assert!(last.next_cursor.is_empty());

    let unfiltered = request(1, SecretBytes::default(), None);
    let page = expect_page(execute(&mut runtime, &mut inventory, &key, &unfiltered)?)?;
    let filtered = request(1, page.next_cursor.clone(), None).with_local_status(revoked);
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &filtered)?,
        WireReason::InvalidCursor,
    );
    assert_eq!(inventory.reads, 3);

    inventory.behavior = ReadBehavior::UnsupportedQuery;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &initial)?,
        WireReason::SelectorUnsupported,
    );
    assert_eq!(inventory.reads, 3);

    inventory.behavior = ReadBehavior::WrongStatus;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &initial)?,
        WireReason::ProviderInvalidResponse,
    );
    Ok(())
}

#[test]
fn lists_bounded_pages_under_current_wallet_and_holder_without_journaling() -> Result<(), TestError>
{
    let mut runtime = runtime()?;
    let mut inventory = Inventory::new()?;
    let key = cursor_key(1)?;
    let mut cursor = SecretBytes::default();
    for expected in ["cred-01", "cred-03", "cred-04"] {
        let mut page = expect_page(execute(
            &mut runtime,
            &mut inventory,
            &key,
            &request(1, cursor, None),
        )?)?;
        assert_eq!(page.summaries.len(), 1);
        assert_eq!(page.summaries[0].credential_id.as_str(), expected);
        cursor = core::mem::take(&mut page.next_cursor);
    }
    assert!(cursor.is_empty());
    assert_eq!(inventory.authorization_checks, 6);
    assert_eq!(runtime.backend().authorization_checks, 6);
    assert!(runtime.backend().journal.is_empty());

    inventory.holder = KeyHandleId::new("holder-3".into())?;
    let empty = expect_page(execute(
        &mut runtime,
        &mut inventory,
        &key,
        &request(1, SecretBytes::default(), None),
    )?)?;
    assert!(empty.summaries.is_empty());
    assert!(empty.next_cursor.is_empty());

    inventory.holder = KeyHandleId::new("holder-1".into())?;
    inventory.populate_maximum = true;
    let mut max_page = expect_page(execute(
        &mut runtime,
        &mut inventory,
        &key,
        &request(
            u32::from(MAX_CREDENTIAL_INVENTORY_PAGE_SIZE),
            SecretBytes::default(),
            None,
        ),
    )?)?;
    assert_eq!(
        max_page.summaries.len(),
        usize::from(MAX_CREDENTIAL_INVENTORY_PAGE_SIZE)
    );
    assert_eq!(
        max_page.next_cursor.len(),
        MAX_CREDENTIAL_INVENTORY_CURSOR_BYTES
    );
    let last_page = expect_page(execute(
        &mut runtime,
        &mut inventory,
        &key,
        &request(
            u32::from(MAX_CREDENTIAL_INVENTORY_PAGE_SIZE),
            core::mem::take(&mut max_page.next_cursor),
            None,
        ),
    )?)?;
    assert_eq!(last_page.summaries.len(), 1);
    assert!(last_page.summaries[0]
        .credential_id
        .as_str()
        .starts_with("0064"));
    assert!(last_page.next_cursor.is_empty());
    Ok(())
}

#[test]
fn continuations_cannot_cross_wallet_holder_principal_filter_or_page_size() -> Result<(), TestError>
{
    let mut runtime = runtime()?;
    let mut inventory = Inventory::new()?;
    let key = cursor_key(1)?;
    let format = Some(CredentialFormat::SdJwtVc);
    let mut first = expect_page(execute(
        &mut runtime,
        &mut inventory,
        &key,
        &request(1, SecretBytes::default(), format),
    )?)?;
    let cursor = core::mem::take(&mut first.next_cursor);
    let same_query = request(1, cursor.clone(), format);

    for change in [
        request(2, cursor.clone(), format),
        request(1, cursor.clone(), None),
    ] {
        assert_failure(
            execute(&mut runtime, &mut inventory, &key, &change)?,
            WireReason::InvalidCursor,
        );
    }

    let other_key = cursor_key(2)?;
    assert_failure(
        execute(&mut runtime, &mut inventory, &other_key, &same_query)?,
        WireReason::InvalidCursor,
    );
    let mut tampered = cursor.as_ref().to_vec();
    tampered[0] ^= 1;
    assert_failure(
        execute(
            &mut runtime,
            &mut inventory,
            &key,
            &request(1, tampered.into(), format),
        )?,
        WireReason::InvalidCursor,
    );
    runtime.backend_mut().bound_wallet_override = Some("wallet-unit-2");
    inventory.wallet = id("wallet-unit-2")?;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &same_query)?,
        WireReason::InvalidCursor,
    );
    runtime.backend_mut().bound_wallet_override = None;
    inventory.wallet = id("wallet-unit-1")?;
    inventory.holder = KeyHandleId::new("holder-2".into())?;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &same_query)?,
        WireReason::InvalidCursor,
    );
    inventory.holder = KeyHandleId::new("holder-1".into())?;
    inventory.scope = 2;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &same_query)?,
        WireReason::InvalidCursor,
    );
    assert_eq!(inventory.reads, 1);

    inventory.scope = 1;
    let second = expect_page(execute(&mut runtime, &mut inventory, &key, &same_query)?)?;
    assert_eq!(second.summaries[0].credential_id.as_str(), "cred-03");
    assert!(second.next_cursor.is_empty());
    inventory.generation = RecordRevision::new(2);
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &same_query)?,
        WireReason::InventoryChanged,
    );
    Ok(())
}

#[test]
fn authorization_expiry_revocation_and_cursor_deadline_fail_closed() -> Result<(), TestError> {
    let mut runtime = runtime()?;
    let mut inventory = Inventory::new()?;
    let key = cursor_key(1)?;
    let first = request(1, SecretBytes::default(), None);
    inventory.deadline = timestamp_at(20)?;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first)?,
        WireReason::AuthorizationExpired,
    );
    assert_eq!(inventory.reads, 0);

    inventory.deadline = timestamp_at(21)?;
    runtime.backend_mut().trusted_now_after_first = Some(21);
    runtime.backend_mut().trusted_time_reads = 0;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first)?,
        WireReason::AuthorizationExpired,
    );
    assert_eq!(inventory.reads, 0);

    runtime.backend_mut().trusted_now_after_first = None;
    runtime.backend_mut().trusted_now_after_second = Some(21);
    runtime.backend_mut().trusted_time_reads = 0;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first)?,
        WireReason::AuthorizationExpired,
    );
    assert_eq!(inventory.reads, 1);

    runtime.backend_mut().trusted_now_after_second = None;
    inventory.deadline = timestamp_at(80)?;
    let mut page = expect_page(execute(&mut runtime, &mut inventory, &key, &first)?)?;
    let next = request(1, core::mem::take(&mut page.next_cursor), None);

    // Renewing current authority must not extend the original cursor deadline.
    inventory.deadline = timestamp_at(1000)?;
    runtime.backend_mut().trusted_now_seconds = Some(80);
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &next)?,
        WireReason::CursorExpired,
    );
    runtime.backend_mut().trusted_now_seconds = Some(19);
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &next)?,
        WireReason::ProviderUnavailable,
    );

    runtime.backend_mut().trusted_now_seconds = Some(20);
    inventory.next_scope = Some(2);
    inventory.authorization_checks = 0;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first)?,
        WireReason::AuthorizationDenied,
    );
    inventory.next_scope = None;
    runtime.backend_mut().authorization_checks = 0;
    runtime.backend_mut().deny_authorization_after_first = true;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first)?,
        WireReason::AuthorizationDenied,
    );
    runtime.backend_mut().deny_authorization_after_first = false;
    inventory.deny = true;
    let reads_before_denial = inventory.reads;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first)?,
        WireReason::AuthorizationDenied,
    );
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &next)?,
        WireReason::AuthorizationDenied,
    );
    assert_eq!(inventory.reads, reads_before_denial);
    Ok(())
}

#[test]
fn provider_failure_and_invalid_or_misbound_pages_never_disclose_rows() -> Result<(), TestError> {
    let mut runtime = runtime()?;
    let mut inventory = Inventory::new()?;
    let key = cursor_key(1)?;
    let first = request(2, SecretBytes::default(), Some(CredentialFormat::SdJwtVc));
    inventory.wallet = id("another-wallet")?;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first)?,
        WireReason::AuthorizationDenied,
    );
    inventory.wallet = id("wallet-unit-1")?;
    inventory.profile = CredentialInventoryStorageProfile::Unspecified;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first)?,
        WireReason::ProviderUnavailable,
    );
    assert_eq!(inventory.reads, 0);
    inventory.profile = CredentialInventoryStorageProfile::FullRecordLocalV1;
    inventory.deny_random = true;
    let needs_cursor = request(1, SecretBytes::default(), None);
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &needs_cursor)?,
        WireReason::ProviderUnavailable,
    );
    inventory.deny_random = false;
    inventory.behavior = ReadBehavior::Unavailable;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first)?,
        WireReason::ProviderUnavailable,
    );

    for behavior in [
        ReadBehavior::WrongHolder,
        ReadBehavior::Duplicate,
        ReadBehavior::Oversized,
        ReadBehavior::WrongFormat,
        ReadBehavior::Tombstone,
        ReadBehavior::VacantContinuation,
    ] {
        inventory.behavior = behavior;
        assert_failure(
            execute(&mut runtime, &mut inventory, &key, &first)?,
            WireReason::ProviderInvalidResponse,
        );
    }
    Ok(())
}

#[test]
fn rejects_out_of_bounds_requests_before_authority_or_storage() -> Result<(), TestError> {
    let mut runtime = runtime()?;
    let mut inventory = Inventory::new()?;
    let key = cursor_key(1)?;
    for request in [
        request(0, SecretBytes::default(), None),
        request(65, SecretBytes::default(), None),
        request(
            1,
            vec![1; MAX_CREDENTIAL_INVENTORY_CURSOR_BYTES + 1].into(),
            None,
        ),
        pb::ListCredentialSummariesRequest {
            page_size: 1,
            cursor: SecretBytes::default(),
            format: Some(buffa::EnumValue::Unknown(i32::MAX)),
            local_status: None,
            expiry_window: Default::default(),
        },
    ] {
        assert!(
            matches!(runtime.execute_list_credential_summaries_v1(&request.encode_to_vec(), &mut inventory, &key), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    assert!(
        matches!(runtime.execute_list_credential_summaries_v1(&[0; 385], &mut inventory, &key), Err(error) if error.reason == ProtoErrorReason::MessageTooLarge)
    );
    assert_eq!(inventory.authorization_checks, 0);
    assert_eq!(inventory.reads, 0);
    Ok(())
}
