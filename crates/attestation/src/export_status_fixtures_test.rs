// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{env, fs, path::PathBuf};

use buffa::Message;
use reallyme_crypto::p256::compressed_public_key_from_private_key;
use zeroize::Zeroizing;

use super::{
    check_wallet_attestation_status, request, scalar, wia_spki, Publication, TokenStatusValue,
    WiaVerifier, CURRENT_LIST_ISSUED_AT, FRESHNESS, LIST_SIGNER, NOW, STATUS_LEAF_DER, URI,
};

const OUTPUT_DIRECTORY_ENV: &str = "WALLET_ATTESTATION_FIXTURE_DIR";

#[test]
#[ignore = "explicitly exports synthetic interoperability fixtures to a new directory"]
fn export_wallet_attestation_status_fixture() {
    let output =
        PathBuf::from(env::var_os(OUTPUT_DIRECTORY_ENV).expect("fixture output directory"));
    assert!(output.is_absolute());

    let input = request(1);
    let publication = Publication::new(URI, CURRENT_LIST_ISSUED_AT, 0);
    let revoked_at = u64::try_from(NOW).expect("fixture publication time");
    let revoked = Publication::new(URI, revoked_at, 1);
    assert_eq!(
        check_wallet_attestation_status(&input, &WiaVerifier, &publication, FRESHNESS),
        Ok(TokenStatusValue::Valid)
    );
    assert_eq!(
        check_wallet_attestation_status(&input, &WiaVerifier, &revoked, FRESHNESS),
        Ok(TokenStatusValue::Invalid)
    );
    let encoded = Zeroizing::new(input.encode_to_vec());
    let wia_key = wia_spki();
    let list_key = compressed_public_key_from_private_key(&scalar(LIST_SIGNER))
        .expect("fixture publication public key");

    // The existing boundary fixture delegates certificate admission to the
    // host. Export the exact sentinel and public key for that test decision.
    fs::create_dir(&output).expect("create new fixture output directory");
    for (name, bytes) in [
        ("status-request.pb", encoded.as_slice()),
        (
            "wallet-instance-attestation.jwt",
            input.compact_client_attestation.as_slice(),
        ),
        ("status-list.jwt", publication.token.as_slice()),
        // Both lists bind the same URI and WIA index for before/after replay.
        ("status-list-revoked.jwt", revoked.token.as_slice()),
        ("wia-signer-spki.der", wia_key.as_slice()),
        ("status-list-signer.sec1", list_key.as_slice()),
        ("status-list-certificate-fixture.bin", STATUS_LEAF_DER),
    ] {
        fs::write(output.join(name), bytes).expect("write synthetic status fixture");
    }
}
