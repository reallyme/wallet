// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use core::cell::Cell;

use buffa::Message;
use reallyme_wallet_lifecycle::WalletLifecycleState;
use reallyme_wallet_proto_codec::wallet_consent_grant::{
    decode_list_wallet_consent_grants_response, decode_wallet_consent_grant_mutation_response,
    encode_create_wallet_consent_grant_request, encode_list_wallet_consent_grants_request,
    encode_withdraw_wallet_consent_grant_request,
};

use super::{
    execute_create_wallet_consent_grant_v1, execute_list_wallet_consent_grants_v1,
    execute_withdraw_wallet_consent_grant_v1, pb, with_active_wallet_consent_grant, Access,
    ListOutcome, MutationOutcome, NonEmptyIdentifier, Reason, UnixTimestamp,
    WalletConsentGrantAuthorization, WalletConsentGrantResult, WalletConsentGrantStore,
    WalletConsentGrantTransaction, Zeroizing,
};

#[path = "consent_grant_fixture_test.rs"]
mod fixture;

use fixture::{lifecycle, Store};

const WALLET: &str = "wallet-instance-a";
const OTHER: &str = "wallet-instance-b";
const NOW: i64 = 1_800_000_100;
const EXPIRY: i64 = 1_800_000_120;

fn id(value: &str) -> NonEmptyIdentifier {
    NonEmptyIdentifier::try_from(value).expect("valid fixture identifier")
}

fn time(value: i64) -> UnixTimestamp {
    UnixTimestamp::from_seconds(value).expect("valid fixture time")
}

fn terms() -> pb::WalletConsentGrantTerms {
    pb::WalletConsentGrantTerms::default()
        .with_purpose_id("proof-of-age")
        .with_claims(vec!["age_over_18".into()])
        .with_credential_type_ids(vec!["urn:example:pid".into()])
        .with_relying_party_id("https://verifier.example")
        .with_retention_kind(pb::ConsentRetentionKind::Until)
        .with_retention_until_unix(NOW + 300)
        .with_transaction_sha256(vec![3; 32])
        .with_valid_until_unix(EXPIRY)
}

fn create(grant: u8) -> pb::CreateWalletConsentGrantRequest {
    pb::CreateWalletConsentGrantRequest::default()
        .with_grant_id(vec![grant; 32])
        .with_terms(terms())
        .with_holder_approval(vec![1])
}

fn withdraw(grant: u8) -> pb::WithdrawWalletConsentGrantRequest {
    pb::WithdrawWalletConsentGrantRequest::default()
        .with_grant_id(vec![grant; 32])
        .with_expected_revision(1)
        .with_idempotency_key(vec![9; 32])
}

fn created(store: &mut Store, request: &pb::CreateWalletConsentGrantRequest) -> MutationOutcome {
    let wire = encode_create_wallet_consent_grant_request(request).expect("bounded request");
    let result =
        execute_create_wallet_consent_grant_v1(&id(WALLET), store, &wire).expect("create outcome");
    decode_wallet_consent_grant_mutation_response(&result)
        .expect("valid create outcome")
        .outcome
        .take()
        .expect("create outcome is set")
}

fn withdrawn(
    store: &mut Store,
    request: &pb::WithdrawWalletConsentGrantRequest,
) -> MutationOutcome {
    let wire = encode_withdraw_wallet_consent_grant_request(request).expect("bounded withdrawal");
    let result = execute_withdraw_wallet_consent_grant_v1(&id(WALLET), store, &wire)
        .expect("withdrawal outcome");
    decode_wallet_consent_grant_mutation_response(&result)
        .expect("valid withdrawal outcome")
        .outcome
        .take()
        .expect("withdrawal outcome is set")
}

fn listed(store: &mut Store, request: &pb::ListWalletConsentGrantsRequest) -> ListOutcome {
    let wire = encode_list_wallet_consent_grants_request(request).expect("bounded list");
    let result =
        execute_list_wallet_consent_grants_v1(&id(WALLET), store, &wire).expect("list outcome");
    decode_list_wallet_consent_grants_response(&result)
        .expect("valid list outcome")
        .outcome
        .take()
        .expect("list outcome is set")
}

fn grant(outcome: MutationOutcome) -> pb::WalletConsentGrantSummary {
    match &outcome {
        MutationOutcome::Grant(grant) => Some(grant.as_ref().clone()),
        MutationOutcome::Error(_) => None,
    }
    .expect("fixture expected a grant")
}

fn page(outcome: ListOutcome) -> pb::WalletConsentGrantPage {
    match &outcome {
        ListOutcome::Page(page) => Some(page.as_ref().clone()),
        ListOutcome::Error(_) => None,
    }
    .expect("fixture expected a page")
}

#[test]
fn create_requires_approval_for_every_term_and_preserves_the_original_attempt() {
    let mut store = Store::new();
    let request = create(1);
    store.approved = Some(request.clone());
    assert_eq!(
        created(&mut store, &create(8)),
        MutationOutcome::Error(Reason::Denied.into())
    );
    for changed in [
        terms().with_purpose_id("marketing"),
        terms().with_claims(vec!["date_of_birth".into()]),
        terms().with_credential_type_ids(vec!["urn:example:other".into()]),
        terms().with_relying_party_id("https://another.example"),
        terms().with_retention_until_unix(NOW + 450),
        terms().with_transaction_sha256(vec![8; 32]),
        terms().with_valid_until_unix(EXPIRY + 1),
    ] {
        assert_eq!(
            created(&mut store, &request.clone().with_terms(changed)),
            MutationOutcome::Error(Reason::Denied.into())
        );
    }
    assert_eq!(store.reads, 0);
    assert_eq!(store.writes, 0);

    let original = grant(created(&mut store, &request));
    assert_eq!(original.terms.as_option(), request.terms.as_option());
    assert_eq!(
        original.state.as_known(),
        Some(pb::WalletConsentGrantState::Active)
    );
    store.now += 1;
    assert_eq!(grant(created(&mut store, &request)), original);
    let changed = request.with_terms(terms().with_purpose_id("different-purpose"));
    store.approved = Some(changed.clone());
    assert_eq!(
        created(&mut store, &changed),
        MutationOutcome::Error(Reason::IdempotencyConflict.into())
    );
    assert_eq!(store.writes, 1);
}

#[test]
fn list_applies_holder_scope_before_pagination_and_refuses_foreign_continuations() {
    let mut store = Store::new();
    for value in [2, 3] {
        let request = create(value);
        store.approved = Some(request.clone());
        grant(created(&mut store, &request));
    }
    let foreign = store.rows[0]
        .clone()
        .with_grant_id(vec![1; 32])
        .with_holder_scope_sha256(vec![8; 32]);
    store.rows.push(foreign);
    let first = pb::ListWalletConsentGrantsRequest::default().with_page_size(1);
    let first_page = page(listed(&mut store, &first));
    assert_eq!(first_page.grants[0].grant_id.as_slice(), &[2; 32]);
    let continuation = first.clone().with_cursor(first_page.next_cursor.clone());
    let last_page = page(listed(&mut store, &continuation));
    assert_eq!(last_page.grants[0].grant_id.as_slice(), &[3; 32]);
    assert!(last_page.next_cursor.is_empty());

    store.holder = [8; 32];
    assert_eq!(
        listed(&mut store, &continuation),
        ListOutcome::Error(Reason::InvalidCursor.into())
    );
    store.holder = [4; 32];
    store.scope = [9; 32];
    assert_eq!(
        listed(&mut store, &continuation),
        ListOutcome::Error(Reason::InvalidCursor.into())
    );
    store.scope = [5; 32];
    assert_eq!(
        listed(&mut store, &continuation.clone().with_page_size(2)),
        ListOutcome::Error(Reason::InvalidCursor.into())
    );
    grant(withdrawn(&mut store, &withdraw(2)));
    assert_eq!(
        listed(&mut store, &continuation),
        ListOutcome::Error(Reason::InvalidCursor.into())
    );
    store.bypass_row_filter = true;
    assert_eq!(
        listed(&mut store, &first),
        ListOutcome::Error(Reason::BindingMismatch.into())
    );
}

#[test]
fn instances_and_principals_cannot_manage_each_others_grants() {
    let mut store = Store::new();
    let request = create(1);
    store.approved = Some(request.clone());
    grant(created(&mut store, &request));
    let list = pb::ListWalletConsentGrantsRequest::default().with_page_size(1);
    let withdrawal = withdraw(1);

    store.lifecycle = lifecycle(OTHER, WalletLifecycleState::Active);
    assert_eq!(
        created(&mut store, &request),
        MutationOutcome::Error(Reason::BindingMismatch.into())
    );
    assert_eq!(
        withdrawn(&mut store, &withdrawal),
        MutationOutcome::Error(Reason::BindingMismatch.into())
    );
    store.lifecycle = lifecycle(WALLET, WalletLifecycleState::Active);
    store.selected = id(OTHER);
    assert_eq!(
        listed(&mut store, &list),
        ListOutcome::Error(Reason::BindingMismatch.into())
    );
    store.selected = id(WALLET);
    store.holder = [8; 32];
    assert_eq!(
        withdrawn(&mut store, &withdrawal),
        MutationOutcome::Error(Reason::NotFound.into())
    );
    assert!(page(listed(&mut store, &list)).grants.is_empty());
    store.bypass_row_filter = true;
    assert_eq!(
        withdrawn(&mut store, &withdrawal),
        MutationOutcome::Error(Reason::BindingMismatch.into())
    );
    assert_eq!(
        listed(&mut store, &list),
        ListOutcome::Error(Reason::BindingMismatch.into())
    );
    store.may_authorize = false;
    assert_eq!(
        withdrawn(&mut store, &withdrawal),
        MutationOutcome::Error(Reason::Denied.into())
    );
    assert_eq!(store.writes, 1);
}

#[test]
fn live_use_refuses_changed_terms_expiry_and_a_withdrawn_grant() {
    let mut store = Store::new();
    let request = create(1);
    store.approved = Some(request.clone());
    grant(created(&mut store, &request));
    let called = Cell::new(false);
    let use_grant = || {
        called.set(true);
        Ok(())
    };
    let attempt = |store: &mut Store, terms: &pb::WalletConsentGrantTerms| {
        called.set(false);
        with_active_wallet_consent_grant(&id(WALLET), store, &[1; 32], terms, use_grant)
            .err()
            .map(|error| error.reason)
    };
    assert_eq!(attempt(&mut store, &terms()), None);
    assert!(called.get());
    assert_eq!(
        attempt(&mut store, &terms().with_transaction_sha256(vec![8; 32])),
        Some(Reason::BindingMismatch)
    );
    assert!(!called.get());
    store.first_write_time = EXPIRY;
    assert_eq!(attempt(&mut store, &terms()), Some(Reason::NotActive));
    assert!(!called.get());
    store.now = EXPIRY;
    let list = pb::ListWalletConsentGrantsRequest::default().with_page_size(1);
    assert_eq!(
        page(listed(&mut store, &list)).grants[0].state.as_known(),
        Some(pb::WalletConsentGrantState::Expired)
    );
    store.now = NOW;
    store.first_write_time = NOW;
    store.may_use = false;
    assert_eq!(attempt(&mut store, &terms()), Some(Reason::Denied));
    assert!(!called.get());
    store.may_use = true;
    store.lifecycle = lifecycle(WALLET, WalletLifecycleState::Suspended);
    assert_eq!(attempt(&mut store, &terms()), Some(Reason::Denied));
    let result = grant(withdrawn(&mut store, &withdraw(1)));
    assert_eq!(
        result.state.as_known(),
        Some(pb::WalletConsentGrantState::Withdrawn)
    );
    store.lifecycle = lifecycle(WALLET, WalletLifecycleState::Active);
    assert_eq!(attempt(&mut store, &terms()), Some(Reason::NotActive));
    assert!(!called.get());
}

#[test]
fn malformed_requests_and_release_denial_leave_no_mutation() {
    let mut store = Store::new();
    let request = create(1);
    let malformed = request.clone().with_holder_approval(Vec::new());
    let wire =
        execute_create_wallet_consent_grant_v1(&id(WALLET), &mut store, &malformed.encode_to_vec())
            .expect("error response");
    assert_eq!(
        decode_wallet_consent_grant_mutation_response(&wire)
            .expect("valid response")
            .outcome,
        Some(MutationOutcome::Error(Reason::InvalidRequest.into()))
    );
    assert_eq!(store.reads, 0);
    let duplicate = request
        .clone()
        .with_terms(terms().with_claims(vec!["age".into(), "age".into()]));
    assert!(encode_create_wallet_consent_grant_request(&duplicate).is_err());
    let oversized = request.clone().with_holder_approval(vec![1; 4_097]);
    assert!(encode_create_wallet_consent_grant_request(&oversized).is_err());
    store.approved = Some(request.clone());
    assert_eq!(
        withdrawn(&mut store, &withdraw(1)),
        MutationOutcome::Error(Reason::NotFound.into())
    );
    store.may_release = false;
    assert_eq!(
        created(&mut store, &request),
        MutationOutcome::Error(Reason::Denied.into())
    );
    assert!(store.rows.is_empty());
    store.may_release = true;
    grant(created(&mut store, &request));
    assert_eq!(
        withdrawn(&mut store, &withdraw(1).with_expected_revision(3)),
        MutationOutcome::Error(Reason::RevisionConflict.into())
    );
    store.may_release = false;
    assert_eq!(
        withdrawn(&mut store, &withdraw(1)),
        MutationOutcome::Error(Reason::Denied.into())
    );
    assert!(store.rows[0].withdrawn_at_unix.is_none());
    assert_eq!(store.writes, 1);
}

#[cfg(unix)]
#[test]
fn withdrawal_reopens_from_durable_storage_and_preserves_the_historical_receipt() {
    use std::{fs, path::PathBuf};

    use reallyme_wallet_proto_codec::{
        policy_records::encode_consent_receipt,
        wallet_consent_grant::decode_wallet_consent_grant_record,
    };
    use reallyme_wallet_types::{
        AttributeName, ConsentAction, ConsentActionKind, ConsentCapture, ConsentDecision,
        ConsentReceipt, ConsentScope, DisclosurePolicyDecision,
    };

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let path = std::env::temp_dir().join(format!(
        "wallet-consent-grant-replay-{}",
        std::process::id()
    ));
    fs::create_dir(&path).expect("new fixture directory");
    let directory = Directory(path);
    let disk = directory.0.join("grant.pb");
    let receipt_path = directory.0.join("receipt.pb");
    let scope = ConsentScope {
        attributes: vec![AttributeName::new("age_over_18".into()).expect("fixture attribute")],
    };
    let receipt = ConsentReceipt {
        capture: ConsentCapture {
            relying_party_id: id("https://verifier.example"),
            requested_scope: scope.clone(),
            selected_action: ConsentAction {
                kind: ConsentActionKind::Disclose,
                scope,
                derivation_id: None,
                derivation_inputs: Vec::new(),
            },
            request_nonce: id("historical-nonce"),
            request_digest: [6; 32],
            policy_decision: DisclosurePolicyDecision::Allowed,
            user_decision: ConsentDecision::Approved,
            captured_at: time(NOW - 1),
        },
        policy: None,
        reader: None,
    };
    let receipt_bytes = encode_consent_receipt(&receipt).expect("historical receipt");
    fs::write(&receipt_path, &receipt_bytes).expect("retain immutable receipt");

    let request = create(1);
    {
        let mut store = Store::new();
        store.disk = Some(disk.clone());
        store.approved = Some(request.clone());
        grant(created(&mut store, &request));
        store.now = NOW + 1;
        store.lost_response = true;
        assert_eq!(
            withdrawn(&mut store, &withdraw(1)),
            MutationOutcome::Error(Reason::Unavailable.into())
        );
        assert_eq!(store.writes, 2);
    }

    let bytes = Zeroizing::new(fs::read(&disk).expect("read durable grant"));
    let mut reopened = Store::new();
    reopened
        .rows
        .push(decode_wallet_consent_grant_record(&bytes).expect("reopen committed withdrawal"));
    reopened.disk = Some(disk);
    reopened.now = NOW + 2;
    let replay = grant(withdrawn(&mut reopened, &withdraw(1)));
    assert_eq!(replay.withdrawn_at_unix, Some(NOW + 1));
    assert_eq!(replay.revision, 2);
    assert_eq!(replay.terms.as_option(), request.terms.as_option());
    assert_eq!(
        replay.state.as_known(),
        Some(pb::WalletConsentGrantState::Withdrawn)
    );
    let different_key = withdraw(1).with_idempotency_key(vec![8; 32]);
    assert_eq!(
        withdrawn(&mut reopened, &different_key),
        MutationOutcome::Error(Reason::IdempotencyConflict.into())
    );
    reopened.approved = Some(request.clone());
    assert_eq!(grant(created(&mut reopened, &request)), replay);
    assert_eq!(reopened.writes, 0);
    let reopened_receipt = Zeroizing::new(fs::read(receipt_path).expect("read prior receipt"));
    assert_eq!(reopened_receipt, receipt_bytes);
}
