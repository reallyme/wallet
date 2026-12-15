// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{lifecycle, wallet, RuntimeError};

#[derive(Debug, thiserror::Error)]
pub(super) enum TestError {
    #[error("missing_response_field")]
    MissingResponseField,
    #[error("runtime")]
    Runtime(#[from] RuntimeError),
    #[error("wallet_types")]
    WalletTypes(#[from] wallet::WalletTypesError),
    #[error("credential_mutation")]
    CredentialMutation(#[from] wallet::CredentialMutationError),
    #[error("wallet_log")]
    WalletLog(#[from] reallyme_wallet_log::WalletLogError),
    #[error("qtsp_receipt")]
    QtspReceipt(#[from] reallyme_wallet_log::QtspDecisionReceiptError),
    #[error("lifecycle")]
    Lifecycle(#[from] lifecycle::LifecycleError),
    #[error("operation_codec")]
    OperationCodec,
    #[error("protobuf")]
    Protobuf(#[from] reallyme_wallet_proto_codec::ProtoError),
}
