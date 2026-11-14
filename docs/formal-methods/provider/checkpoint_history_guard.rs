// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Require an exact retained copy of every materialized active operation.
///
/// Checking just a row count, generation, dataset position, or the current
/// record head would miss consumed evidence or permit a substituted operation.
/// The current checkpoint format retains materialized operation history.
fn validate_retained_active_history(
    transaction: &Transaction<'_>,
    candidate: &[u8; 32],
) -> Result<()> {
    let active = active_projection_id(transaction)?;
    let omitted: bool = transaction
        .query_row(
            "SELECT EXISTS (
                SELECT 1
                  FROM vaultwallet_operations current
                  JOIN vaultwallet_operation_profiles current_profile
                    ON current_profile.operation_order = current.insertion_order
                   AND current_profile.materialized = 1
                 WHERE current.projection_id = ?1
                   AND NOT EXISTS (
                       SELECT 1
                         FROM vaultwallet_operations restored
                         JOIN vaultwallet_operation_profiles restored_profile
                           ON restored_profile.operation_order = restored.insertion_order
                          AND restored_profile.materialized = 1
                        WHERE restored.projection_id = ?2
                          AND restored.writer_id = current.writer_id
                          AND restored.writer_sequence = current.writer_sequence
                          AND restored.operation_commitment = current.operation_commitment
                   )
             )",
            params![active.as_slice(), candidate.as_slice()],
            |row| row.get(0),
        )
        .map_err(|_| storage_error())?;
    if omitted {
        return Err(Error::new(ErrorReason::CheckpointRebaseConflict));
    }
    Ok(())
}
