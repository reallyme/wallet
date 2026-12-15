// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;

use super::{into_decoded_launch, pb, Problem};

#[test]
fn retired_browser_field_cannot_launch_a_flow() -> Result<(), buffa::DecodeError> {
    // The previous v1 descriptor encodes an empty JSON object in field 2.
    let mut encoded = [0x12, 0x02, b'{', b'}'].as_slice();
    let launch = pb::OidfWalletLaunchRequest::decode(&mut encoded)?;
    assert!(matches!(
        into_decoded_launch(launch),
        Err(Problem::InvalidRequest)
    ));
    Ok(())
}
