#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../docs/formal-methods"
jar="${RUNNER_TEMP}/tla2tools.jar"
curl --fail --silent --show-error --location --retry 3 --max-time 180 \
  "https://github.com/tlaplus/tlaplus/releases/download/v${TLC_VERSION}/tla2tools.jar" \
  --output "${jar}"
printf '%s  %s\n' "${TLC_SHA256}" "${jar}" | sha256sum --check --strict
java -XX:+UseParallelGC -Xmx1g -jar "${jar}" -workers 2 \
  -metadir "${RUNNER_TEMP}/wallet-tlc" ConsentCapture.tla
java -XX:+UseParallelGC -Xmx1g -jar "${jar}" -workers 2 \
  -metadir "${RUNNER_TEMP}/wallet-tlc-same-nonce" \
  -config ConsentCaptureSameNonce.cfg ConsentCapture.tla
java -XX:+UseParallelGC -Xmx1g -jar "${jar}" -workers 2 \
  -metadir "${RUNNER_TEMP}/wallet-tlc-lifecycle" LifecycleStorage.tla
java -XX:+UseParallelGC -Xmx1g -jar "${jar}" -workers 2 \
  -metadir "${RUNNER_TEMP}/wallet-tlc-checkpoint" LifecycleCheckpoint.tla

java -XX:+UseParallelGC -Xmx1g -jar "${jar}" -workers 2 \
  -metadir "${RUNNER_TEMP}/wallet-tlc-migration" MigrationCutover.tla

java -XX:+UseParallelGC -Xmx1g -jar "${jar}" -workers 2 \
  -metadir "${RUNNER_TEMP}/wallet-tlc-execution" ExecutionFence.tla
java -XX:+UseParallelGC -Xmx1g -jar "${jar}" -workers 2 \
  -metadir "${RUNNER_TEMP}/wallet-tlc-audit" AuditChain.tla
java -XX:+UseParallelGC -Xmx1g -jar "${jar}" -workers 2 \
  -metadir "${RUNNER_TEMP}/wallet-tlc-flow-submission" FlowSubmission.tla

check_counterexample() {
  local model="$1" config="$2" invariant="$3" output="${RUNNER_TEMP}/${2}.log" tlc_exit=0
  java -XX:+UseParallelGC -Xmx1g -jar "${jar}" -workers 2 \
    -metadir "${RUNNER_TEMP}/${config%.cfg}" -config "${config}" "${model}.tla" \
    > "${output}" 2>&1 || tlc_exit=$?
  cat "${output}"
  test "${tlc_exit}" -eq 12
  grep -Fq "Invariant ${invariant} is violated." "${output}"
}
check_counterexample LifecycleCheckpoint LifecycleCheckpointWithoutHistoryGuard.cfg NoEvidenceReuse
check_counterexample LifecycleCheckpoint LifecycleCheckpointWithoutActivationGuard.cfg NoLifecycleRollback
check_counterexample MigrationCutover MigrationCutoverWithoutAtomicity.cfg NoPartialCommit
check_counterexample MigrationCutover MigrationCutoverWithoutDestinationGuard.cfg ExclusiveAuthority
check_counterexample MigrationCutover MigrationCutoverWithoutRevisionCheck.cfg CommitUsesCurrentRevision
check_counterexample MigrationCutover MigrationCutoverWithoutEvidenceBinding.cfg CommitUsesBoundEvidence
check_counterexample ExecutionFence ExecutionFenceWithoutGeneration.cfg ExecutionUsesCurrentGeneration
check_counterexample ExecutionFence ExecutionFenceWithoutRetirementGate.cfg ExecutionUsesCurrentGeneration
check_counterexample ExecutionFence ExecutionFenceWithoutDurableAudit.cfg AuthorizationDurableBeforeEffect
check_counterexample ExecutionFence ExecutionFenceWithoutReplayGuard.cfg SingleUse
check_counterexample AuditChain AuditChainWithoutLinkCheck.cfg OnlyAnchoredChainAccepted
check_counterexample AuditChain AuditChainWithoutTrustedHead.cfg OnlyAnchoredChainAccepted
check_counterexample ExecutionFence ExecutionFenceWithoutCompletedAudit.cfg CompletedAuditRequiresExecution
check_counterexample ExecutionFence ExecutionFenceWithoutAuditOnRelease.cfg ReleasedResultHasDurableAudit
check_counterexample FlowSubmission FlowSubmissionWithoutRevisionCheck.cfg OneReservation
check_counterexample FlowSubmission FlowSubmissionWithoutTimeoutRetention.cfg OneReservation
check_counterexample FlowSubmission FlowSubmissionWithoutDeliveryClassification.cfg NoFalseCancellation
check_counterexample FlowSubmission FlowSubmissionWithoutDeadline.cfg DeadlineAuthorization
