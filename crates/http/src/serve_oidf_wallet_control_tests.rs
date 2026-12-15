// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use super::{driven_state, TEST_CONTROL_TOKEN};

#[test]
fn reset_during_an_inflight_launch_stays_effective() {
    use super::super::oidf_wallet_harness_state::LaunchStatus;

    let state = driven_state();
    let before_reset = state.launch_epoch().expect("epoch is readable");
    state.reset().expect("reset succeeds");
    state
        .record_browser_api(before_reset, 1, LaunchStatus::Completed, None, None)
        .expect("late record still answers its caller");
    assert!(state.latest().expect("latest is readable").is_none());

    let after_reset = state.launch_epoch().expect("epoch is readable");
    state
        .record_browser_api(after_reset, 1, LaunchStatus::Completed, None, None)
        .expect("current record is stored");
    assert!(state.latest().expect("latest is readable").is_some());
}

#[test]
fn host_and_control_token_checks_are_exact() {
    use axum::http::header::{AUTHORIZATION, HOST};
    use axum::http::{HeaderMap, HeaderValue};

    let state = driven_state();
    let host = |value: &'static str| {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static(value));
        state.allows_host(&headers)
    };
    assert!(host("127.0.0.1:8787"));
    for rejected in [
        "127.0.0.1:8788",
        "127.0.0.1",
        "127.0.0.1:8787.",
        "localhost:8787",
    ] {
        assert!(!host(rejected));
    }
    let mut repeated = HeaderMap::new();
    repeated.append(HOST, HeaderValue::from_static("127.0.0.1:8787"));
    repeated.append(HOST, HeaderValue::from_static("127.0.0.1:8787"));
    assert!(!state.allows_host(&repeated));

    let control = |value: String| {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&value).expect("valid header"),
        );
        state.authorizes_control(&headers)
    };
    assert!(control(format!("Bearer {TEST_CONTROL_TOKEN}")));
    assert!(control(format!("bearer {TEST_CONTROL_TOKEN}")));
    assert!(!control(format!("Basic {TEST_CONTROL_TOKEN}")));
    assert!(!control(format!("Bearer {TEST_CONTROL_TOKEN}x")));
    assert!(!control("Bearer short".to_owned()));
}
