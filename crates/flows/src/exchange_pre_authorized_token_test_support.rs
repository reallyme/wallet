// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_types::NonEmptyIdentifier;

use super::OpenId4VciAccessTokenHandle;
use crate::OpenId4VciIssuanceSession;

pub(crate) fn token_handle_for_session(
    id: NonEmptyIdentifier,
    session: &OpenId4VciIssuanceSession,
) -> OpenId4VciAccessTokenHandle {
    let mut handle = OpenId4VciAccessTokenHandle::from_transport(id);
    handle.bind_to_session(session);
    handle
}
