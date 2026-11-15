// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};

use super::{prepare_wallet_migration_cutover, WalletMigrationBinding};
use crate::{
    apply_wallet_lifecycle_event as apply, ensure_wallet_operation_allowed, new_wallet_lifecycle,
    restore_wallet_lifecycle, validate_wallet_lifecycle_successor, LifecycleError,
    LifecycleErrorReason as Reason, LifecycleResult, WalletLifecycleEvent as Event,
    WalletLifecycleEvidenceKind as Kind, WalletLifecycleEvidenceRecord as Evidence,
    WalletLifecycleRecord, WalletLifecycleState as State, WalletOperation,
};

#[test]
fn only_the_bound_atomic_cutover_can_activate_a_reserved_destination() -> LifecycleResult<()> {
    let fixture = fixture()?;
    for event in [
        Event::CompleteMigration,
        Event::CompleteProvisioning,
        Event::MarkFailed,
    ] {
        let kind = if event == Event::CompleteProvisioning {
            Kind::Provisioning
        } else {
            Kind::Migration
        };
        let evidence = proof("ordinary", fixture.binding.destination(), event, kind, 5)?;
        assert_eq!(
            apply(
                fixture.destination.clone(),
                event,
                evidence.occurred_at,
                Some(&evidence)
            ),
            Err(LifecycleError::new(Reason::InvalidTransition))
        );
    }

    let (withdrawn, active) = cutover(&fixture, &fixture.binding, &fixture.activation)?;
    assert_eq!(withdrawn.state(), State::WithdrawalPending);
    assert_eq!(active.state(), State::Active);
    for operation in [
        WalletOperation::BeginIssuance,
        WalletOperation::PresentCredential,
        WalletOperation::SignWithWalletKey,
        WalletOperation::RenewAttestation,
    ] {
        assert!(ensure_wallet_operation_allowed(&fixture.source, operation).is_ok());
        assert!(ensure_wallet_operation_allowed(&fixture.destination, operation).is_err());
        assert!(ensure_wallet_operation_allowed(&withdrawn, operation).is_err());
        assert!(ensure_wallet_operation_allowed(&active, operation).is_ok());
    }
    assert!(validate_wallet_lifecycle_successor(
        &fixture.destination,
        &active,
        &fixture.activation
    )
    .is_err());
    let restored = restore_wallet_lifecycle(
        fixture.destination.wallet_instance_id().clone(),
        fixture.destination.state(),
        fixture.destination.updated_at(),
        fixture.destination.last_event(),
        fixture.destination.resume_state(),
        fixture.destination.failed_from(),
        fixture.destination.last_evidence().cloned(),
    )?;
    assert_eq!(restored, fixture.destination);
    Ok(())
}

#[test]
fn cutover_rejects_wrong_pair_attempt_authority_and_rolled_back_evidence() -> LifecycleResult<()> {
    let fixture = fixture()?;
    let wrong_attempt = WalletMigrationBinding::new(
        fixture.binding.source().clone(),
        fixture.binding.destination().clone(),
        &[0x22; 32],
    )?;
    let reversed = WalletMigrationBinding::new(
        fixture.binding.destination().clone(),
        fixture.binding.source().clone(),
        &[0x21; 32],
    )?;
    assert_eq!(
        cutover(&fixture, &wrong_attempt, &fixture.activation),
        Err(LifecycleError::new(Reason::InvalidEvidence))
    );
    assert_eq!(
        cutover(&fixture, &reversed, &fixture.activation),
        Err(LifecycleError::new(Reason::InvalidTransition))
    );
    let mut changed = fixture.activation.clone();
    changed.authority_id = id("different-authority")?;
    assert_eq!(
        cutover(&fixture, &fixture.binding, &changed),
        Err(LifecycleError::new(Reason::InvalidEvidence))
    );
    changed = fixture.activation.clone();
    changed.occurred_at = time(3)?;
    assert_eq!(
        cutover(&fixture, &fixture.binding, &changed),
        Err(LifecycleError::new(Reason::ClockRollback))
    );
    changed = fixture.activation.clone();
    changed.id = fixture.withdrawal.id.clone();
    assert_eq!(
        cutover(&fixture, &fixture.binding, &changed),
        Err(LifecycleError::new(Reason::InvalidEvidence))
    );
    Ok(())
}

fn cutover(
    fixture: &Fixture,
    binding: &WalletMigrationBinding,
    activation: &Evidence,
) -> LifecycleResult<(WalletLifecycleRecord, WalletLifecycleRecord)> {
    prepare_wallet_migration_cutover(
        binding,
        &fixture.source,
        &fixture.destination,
        &fixture.withdrawal,
        activation,
    )
}

struct Fixture {
    source: WalletLifecycleRecord,
    destination: WalletLifecycleRecord,
    binding: WalletMigrationBinding,
    withdrawal: Evidence,
    activation: Evidence,
}

fn fixture() -> LifecycleResult<Fixture> {
    let binding =
        WalletMigrationBinding::new(id("source-unit")?, id("destination-unit")?, &[0x21; 32])?;
    let mut source = new_wallet_lifecycle(binding.source().clone(), time(1)?);
    for (label, event, seconds) in [
        ("provision", Event::BeginProvisioning, 2),
        ("activate", Event::CompleteProvisioning, 3),
    ] {
        let evidence = proof(label, binding.source(), event, Kind::Provisioning, seconds)?;
        source = apply(source, event, evidence.occurred_at, Some(&evidence))?;
    }
    let destination = new_wallet_lifecycle(binding.destination().clone(), time(1)?);
    let mut reserve = proof(
        "reserve",
        binding.destination(),
        Event::BeginMigration,
        Kind::PortabilityImport,
        4,
    )?;
    reserve.evidence_ref = binding.evidence_ref().clone();
    let destination = apply(
        destination,
        reserve.event,
        reserve.occurred_at,
        Some(&reserve),
    )?;
    let mut withdrawal = proof(
        "withdraw",
        binding.source(),
        Event::BeginWithdrawal,
        Kind::Withdrawal,
        5,
    )?;
    withdrawal.evidence_ref = binding.evidence_ref().clone();
    let mut activation = proof(
        "import",
        binding.destination(),
        Event::CompleteMigration,
        Kind::PortabilityImport,
        5,
    )?;
    activation.evidence_ref = binding.evidence_ref().clone();
    Ok(Fixture {
        source,
        destination,
        binding,
        withdrawal,
        activation,
    })
}

fn proof(
    label: &str,
    wallet: &NonEmptyIdentifier,
    event: Event,
    kind: Kind,
    seconds: i64,
) -> LifecycleResult<Evidence> {
    Ok(Evidence {
        id: id(label)?,
        wallet_instance_id: wallet.clone(),
        kind,
        event,
        occurred_at: time(seconds)?,
        authority_id: id("authority")?,
        evidence_ref: id("evidence")?,
        evidence_digest: vec![0x31; 32],
    })
}

fn id(value: &str) -> LifecycleResult<NonEmptyIdentifier> {
    NonEmptyIdentifier::try_from(value).map_err(|_| LifecycleError::new(Reason::InvalidEvidence))
}

fn time(seconds: i64) -> LifecycleResult<UnixTimestamp> {
    UnixTimestamp::from_seconds(seconds).map_err(|_| LifecycleError::new(Reason::InvalidEvidence))
}
