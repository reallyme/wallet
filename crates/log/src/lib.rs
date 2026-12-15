// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! User-visible transaction and QTSP decision log boundary.

mod append;
mod error;
mod qtsp_receipt;
mod validate;

pub use append::{append_qtsp_decision_record, append_transaction_entry, WalletTransactionLog};
pub use error::{WalletLogError, WalletLogErrorReason, WalletLogResult};
pub use qtsp_receipt::{
    verify_qtsp_decision, QtspDecisionContext, QtspDecisionReceipt, QtspDecisionReceiptClaims,
    QtspDecisionReceiptError, QtspDecisionReceiptErrorReason, QtspDecisionReceiptResult,
    QtspDecisionReceiptVerifier, VerifiedQtspDecision, VerifiedQtspDecisionLog,
};
pub use reallyme_wallet_types::MAX_TRANSACTION_LOG_DISCLOSED_ATTRIBUTES;
pub use validate::{
    chain_transaction_log_entry, validate_qtsp_decision_record, validate_transaction_log_chain,
    validate_transaction_log_chain_to_head, validate_transaction_log_entry,
    validate_transaction_log_successor,
};

mod history;
pub use history::{
    append_history_record, chain_history_record, export_history_page, validate_history_metadata,
    validate_history_record, verify_history_page, HistoryError, HistoryErrorReason,
};
