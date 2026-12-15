// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    cell::Cell,
    rc::Rc,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc,
    },
};

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::credential_format_to_proto;
use reallyme_wallet_types::{CredentialFormat, RecordRevision};

use super::{
    PortableDidAssertionKeyImport, PortableDidAssertionKeyImportAuthorityScope,
    PortableDidAssertionKeyImportLease, StorageError, StorageErrorReason, StorageResult,
    UnixTimestamp, WalletPortableDidAssertionKeyImportAuthorityGuard,
    WalletPortableDidAssertionKeyImportCommitClock,
};
use crate::{OperationIdempotencyKey, OperationRequestDigest};

const ADMITTED_AT: i64 = 100;
const EXPIRES_AT: i64 = 150;
const PRINCIPAL_SCOPE: [u8; 32] = [0x71; 32];
const GRANT_SCOPE: [u8; 32] = [0x72; 32];

struct AuthorityFixture {
    binding: pb::PortableDidAssertionKeyBindingV1,
    key: OperationIdempotencyKey,
    digest: OperationRequestDigest,
}

impl AuthorityFixture {
    fn new() -> StorageResult<Self> {
        // Compressed P-256 base point, used only for the public binding shape.
        let point = [
            0x03, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
            0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
            0x45, 0xd8, 0x98, 0xc2, 0x96,
        ];
        Ok(Self {
            binding: pb::PortableDidAssertionKeyBindingV1::default()
                .with_wallet_instance_id("wallet-instance-1")
                .with_key_record_id("portable-key-1")
                .with_did_record_id("did-record-1")
                .with_did("did:me:me1holder")
                .with_verification_method_id("did:me:me1holder#assertion")
                .with_admitted_did_head_sha256(vec![0x61; 32])
                .with_p256_public_key_sec1_compressed(point.to_vec())
                .with_credential_format(credential_format_to_proto(CredentialFormat::SdJwtVc))
                .with_wrapping_key_reference(vec![0xb4; 32])
                .with_wrapping_key_epoch(1),
            key: OperationIdempotencyKey::from_slice(&[0x31; 32])?,
            digest: OperationRequestDigest::new([0x32; 32]),
        })
    }

    fn attempt(&self) -> PortableDidAssertionKeyImport<'_> {
        PortableDidAssertionKeyImport {
            idempotency_key: &self.key,
            request_digest: &self.digest,
            binding: &self.binding,
            did_revision: RecordRevision::new(9),
            lifecycle_revision: RecordRevision::new(4),
            principal_scope_sha256: &PRINCIPAL_SCOPE,
        }
    }
}

#[derive(Default)]
struct AuthorityState {
    observed: Cell<bool>,
    revoked: Cell<bool>,
}

struct ThreadLocalGuard {
    admitted: AuthorityFixture,
    state: Rc<AuthorityState>,
}

impl ThreadLocalGuard {
    fn new(state: &Rc<AuthorityState>) -> StorageResult<Self> {
        Ok(Self {
            admitted: AuthorityFixture::new()?,
            state: Rc::clone(state),
        })
    }
}

impl WalletPortableDidAssertionKeyImportAuthorityGuard for ThreadLocalGuard {
    fn recheck_live(
        &mut self,
        scope: &PortableDidAssertionKeyImportAuthorityScope<'_>,
    ) -> StorageResult<()> {
        self.state.observed.set(true);
        let expected = self.admitted.attempt();
        let actual = &scope.attempt;
        if self.state.revoked.get()
            || actual.binding != expected.binding
            || actual.did_revision != expected.did_revision
            || actual.lifecycle_revision != expected.lifecycle_revision
            || actual.idempotency_key != expected.idempotency_key
            || actual.request_digest != expected.request_digest
            || actual.principal_scope_sha256 != expected.principal_scope_sha256
            || scope.grant_scope_sha256 != &GRANT_SCOPE
        {
            return Err(denied());
        }
        Ok(())
    }
}

struct Clock(AtomicI64);

impl WalletPortableDidAssertionKeyImportCommitClock for Clock {
    fn trusted_now(&self) -> StorageResult<UnixTimestamp> {
        timestamp(self.0.load(Ordering::Acquire))
    }
}

#[test]
fn commit_veto_is_owned_without_moving_the_live_guard() -> StorageResult<()> {
    let fixture = AuthorityFixture::new()?;
    let state = Rc::new(AuthorityState::default());
    let clock = Arc::new(Clock(AtomicI64::new(ADMITTED_AT)));
    let mut guard = ThreadLocalGuard::new(&state)?;
    let mut lease = issue(fixture.attempt(), &GRANT_SCOPE, &mut guard, &clock)?;
    assert!(state.observed.replace(false));

    // Exercise the SQLite hook's Send and lifetime bounds with a non-Send guard.
    let veto = lease.commit_veto();
    let mut hook = commit_veto(move || veto.check_at_commit());
    hook()?;
    assert!(!state.observed.get());
    assert_eq!(lease.release_result(42)?, 42);
    assert!(state.observed.get());

    drop(lease);
    assert_eq!(hook(), Err(denied()));
    Ok(())
}

#[test]
fn deadline_and_rollback_veto_commit_and_receipt_release() -> StorageResult<()> {
    let fixture = AuthorityFixture::new()?;
    let state = Rc::new(AuthorityState::default());
    let clock = Arc::new(Clock(AtomicI64::new(ADMITTED_AT)));
    let mut guard = ThreadLocalGuard::new(&state)?;
    let mut lease = issue(fixture.attempt(), &GRANT_SCOPE, &mut guard, &clock)?;
    let veto = lease.commit_veto();
    let expired = StorageError::new(StorageErrorReason::AuthorizationExpired);
    clock.0.store(EXPIRES_AT - 1, Ordering::Release);
    assert_eq!(veto.check_at_commit(), Ok(()));
    clock.0.store(EXPIRES_AT, Ordering::Release);
    assert_eq!(veto.check_at_commit(), Err(expired));
    assert_eq!(lease.release_result(42), Err(expired));
    clock.0.store(EXPIRES_AT - 1, Ordering::Release);
    assert_eq!(lease.release_result(42), Err(expired));
    clock.0.store(ADMITTED_AT - 1, Ordering::Release);
    assert_eq!(veto.check_at_commit(), Err(expired));
    Ok(())
}

#[test]
fn lost_authority_withholds_the_receipt_and_invalidates_the_veto() -> StorageResult<()> {
    let fixture = AuthorityFixture::new()?;
    let state = Rc::new(AuthorityState::default());
    let clock = Arc::new(Clock(AtomicI64::new(ADMITTED_AT)));
    let mut guard = ThreadLocalGuard::new(&state)?;
    let mut lease = issue(fixture.attempt(), &GRANT_SCOPE, &mut guard, &clock)?;
    let veto = lease.commit_veto();
    state.revoked.set(true);
    assert_eq!(lease.release_result(42), Err(denied()));
    assert_eq!(veto.check_at_commit(), Err(denied()));
    Ok(())
}

#[test]
fn lease_denies_substitution_of_the_exact_authorized_scope() -> StorageResult<()> {
    let fixture = AuthorityFixture::new()?;
    let state = Rc::new(AuthorityState::default());
    let clock = Arc::new(Clock(AtomicI64::new(ADMITTED_AT)));
    let mut guard = ThreadLocalGuard::new(&state)?;
    let other_wallet = fixture
        .binding
        .clone()
        .with_wallet_instance_id("wallet-instance-2");
    let other_method = fixture
        .binding
        .clone()
        .with_verification_method_id("did:me:me1holder#other");
    let other_head = fixture
        .binding
        .clone()
        .with_admitted_did_head_sha256(vec![0x62; 32]);
    for binding in [&other_wallet, &other_method, &other_head] {
        let substituted = PortableDidAssertionKeyImport {
            binding,
            ..fixture.attempt()
        };
        assert_eq!(
            issue(substituted, &GRANT_SCOPE, &mut guard, &clock).err(),
            Some(denied())
        );
    }
    let wrong_key = OperationIdempotencyKey::from_slice(&[0x41; 32])?;
    let wrong_digest = OperationRequestDigest::new([0x42; 32]);
    let substitutions = [
        PortableDidAssertionKeyImport {
            idempotency_key: &wrong_key,
            ..fixture.attempt()
        },
        PortableDidAssertionKeyImport {
            request_digest: &wrong_digest,
            ..fixture.attempt()
        },
        PortableDidAssertionKeyImport {
            did_revision: RecordRevision::new(10),
            ..fixture.attempt()
        },
        PortableDidAssertionKeyImport {
            lifecycle_revision: RecordRevision::new(5),
            ..fixture.attempt()
        },
        PortableDidAssertionKeyImport {
            principal_scope_sha256: &[0x73; 32],
            ..fixture.attempt()
        },
    ];
    for substituted in substitutions {
        assert_eq!(
            issue(substituted, &GRANT_SCOPE, &mut guard, &clock).err(),
            Some(denied())
        );
    }
    assert_eq!(
        issue(fixture.attempt(), &[0x74; 32], &mut guard, &clock).err(),
        Some(denied())
    );
    Ok(())
}

fn issue<'a>(
    attempt: PortableDidAssertionKeyImport<'a>,
    grant_scope: &'a [u8; 32],
    guard: &'a mut ThreadLocalGuard,
    clock: &Arc<Clock>,
) -> StorageResult<PortableDidAssertionKeyImportLease<'a>> {
    let clock = Arc::clone(clock);
    PortableDidAssertionKeyImportLease::new(
        attempt,
        grant_scope,
        timestamp(ADMITTED_AT)?,
        timestamp(EXPIRES_AT)?,
        guard,
        clock,
    )
}

fn commit_veto(
    hook: impl FnMut() -> StorageResult<()> + Send + 'static,
) -> impl FnMut() -> StorageResult<()> + Send + 'static {
    hook
}

fn timestamp(seconds: i64) -> StorageResult<UnixTimestamp> {
    UnixTimestamp::from_seconds(seconds).map_err(|_| denied())
}

const fn denied() -> StorageError {
    StorageError::new(StorageErrorReason::AuthorizationDenied)
}
