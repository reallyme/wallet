// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_proto::SecretString;

// Domain identifier constructors immediately take ownership and wipe invalid
// inputs. Transfer the allocation without cloning private text along that path.
pub(crate) fn take_proto_text(value: &mut SecretString) -> String {
    let mut owner = core::mem::take(value).into_zeroizing();
    core::mem::take(&mut *owner)
}
