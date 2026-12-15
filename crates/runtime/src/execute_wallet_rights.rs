// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Read the authenticated local rights journal through generated requests.

use pb::{
    wallet_rights_request::Operation, wallet_rights_response::Outcome,
    WalletRightsErrorReason as Reason,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    wallet_rights::{decode_request, encode_response},
    ProtoResult,
};
use reallyme_wallet_storage::rights_journal::{
    WalletRightsAccess as Access, WalletRightsResult, WalletRightsStore,
};
use reallyme_wallet_types::NonEmptyIdentifier;
use zeroize::Zeroizing;

/// Execute one holder query. Admission is never exposed on the read boundary.
pub fn execute_wallet_rights_v1(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletRightsStore,
    wire: &[u8],
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let request = decode_request(wire);
    let result = match request
        .as_ref()
        .ok()
        .and_then(|request| request.operation.as_ref())
    {
        Some(Operation::ListRequests(query)) => store.read_rights(wallet, Access::List, |items| {
            page(items, query).and_then(encode)
        }),
        Some(Operation::GetRequestStatus(query)) => {
            let id = query.request_sha256.as_slice();
            store.read_rights(wallet, Access::Status(id), |items| {
                let [item] = items else {
                    return Err(Reason::InvalidStoredRecord.into());
                };
                if item.binding.request_sha256.as_slice() != id {
                    return Err(Reason::InvalidStoredRecord.into());
                }
                encode(Outcome::Status(Box::new(status(item))))
            })
        }
        None => Err(Reason::InvalidRequest.into()),
    };
    match result {
        Ok(reply) => Ok(reply),
        Err(error) => encode_response(
            &pb::WalletRightsResponse::default().with_outcome(Outcome::Error(error.reason.into())),
        ),
    }
}

fn encode(outcome: Outcome) -> WalletRightsResult<Zeroizing<Vec<u8>>> {
    encode_response(&pb::WalletRightsResponse::default().with_outcome(outcome))
        .map_err(|_| Reason::InvalidStoredRecord.into())
}

fn status(receipt: &pb::WalletRightsReceipt) -> pb::WalletRightsRequestStatus {
    pb::WalletRightsRequestStatus::default()
        .with_request_sha256(receipt.binding.request_sha256.clone())
        .with_kind(receipt.binding.kind)
        .with_revision(receipt.revision)
        .with_state(receipt.state)
        .with_recorded_at_unix(receipt.recorded_at_unix)
}

fn page(
    items: &[pb::WalletRightsReceipt],
    query: &pb::ListWalletRightsRequestsRequest,
) -> WalletRightsResult<Outcome> {
    let offset = usize::try_from(query.after_count).map_err(|_| Reason::InvalidRequest)?;
    let size = usize::try_from(query.page_size).map_err(|_| Reason::InvalidRequest)?;
    let remaining = items.get(offset..).ok_or(Reason::InvalidRequest)?;
    let mut page = pb::WalletRightsRequestPage::default()
        .with_requests(remaining.iter().take(size).map(status).collect::<Vec<_>>());
    if remaining.len() > size {
        page.next_after_count = Some(
            query
                .after_count
                .checked_add(query.page_size)
                .ok_or(Reason::InvalidRequest)?,
        );
    }
    Ok(Outcome::Page(Box::new(page)))
}
