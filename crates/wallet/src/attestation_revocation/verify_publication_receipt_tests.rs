// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    encode_wallet_attestation_revocation_publication, pb, unverified,
    CommittedWalletAttestationRevocationPublication,
    NativeWalletAttestationRevocationReceiptVerifier, NonZeroU64, TokenStatusListFreshnessPolicy,
    WalletAttestationRevocationAcknowledgement, WalletAttestationRevocationPublicationSource,
    WalletAttestationRevocationReceiptVerifier, WalletAttestationRevocationResult, Zeroizing,
    MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES,
};

const PROVIDER: [u8; 32] = [1; 32];
const URI: &str = "https://wallet-provider.example/publication";
const REVISION: u64 = 7;
const PUBLISHED: i64 = 1_800_000_100;
const PROOF: &[u8] = b"provisioned receipt proof fixture";
const CERTIFICATE: &[u8] = &[0x30, 0x01, 0x00];
const SIGNER_KEY: [u8; 33] = [
    0x03, 0x7c, 0xf2, 0x7b, 0x18, 0x8d, 0x03, 0x4f, 0x7e, 0x8a, 0x52, 0x38, 0x03, 0x04, 0xb5, 0x1a,
    0xc3, 0xc0, 0x89, 0x69, 0xe2, 0x77, 0xf2, 0x1b, 0x35, 0xa6, 0x0b, 0x48, 0xfc, 0x47, 0x66, 0x99,
    0x78,
];
// The attestation status fixture exporter signs this synthetic list. Its
// first three entries are invalid, valid, and suspended, in that order.
const STATUS_LIST: &str = concat!(
    "eyJhbGciOiJFUzI1NiIsInR5cCI6InN0YXR1c2xpc3Qrand0IiwieDVjIjpbIk1BRUEiXX0.",
    "eyJzdWIiOiJodHRwczovL3dhbGxldC1wcm92aWRlci5leGFtcGxlL3B1YmxpY2F0aW9uIiw",
    "iaWF0IjoxODAwMDAwMDkwLCJzdGF0dXNfbGlzdCI6eyJiaXRzIjoyLCJsc3QiOiJlTnBUQk",
    "FBQUlnQWkifX0.Y1Ku-5XumutD8i6eBnrzqj6JHfc0wnBmb7n6Nshra9_tOijaMkfzl0Jxs",
    "6oAcyk4B14kxlub-llYSjdDGY_xAw"
);

fn intent(uri: &str, index: u64) -> pb::WalletAttestationRevocationIntent {
    pb::WalletAttestationRevocationIntent::default()
        .with_target(
            pb::WalletAttestationRevocationTarget::default()
                .with_provider_trust_source_id(PROVIDER.to_vec())
                .with_attestation_signer_spki_sha256(vec![2; 32])
                .with_wallet_unit_id("fixture-wallet-unit")
                .with_attestation_sha256(vec![3; 32])
                .with_status_list_uri(uri)
                .with_status_list_index(index)
                .with_assignment_revision(1),
        )
        .with_actor_scope_sha256(vec![4; 32])
        .with_idempotency_key(vec![5; 32])
}

struct Archive {
    receipt: pb::WalletAttestationRevocationReceipt,
    jwt: Zeroizing<Vec<u8>>,
    approved_claims: Zeroizing<Vec<u8>>,
    may_verify_acknowledgement: bool,
    signer: [u8; 33],
    reads: AtomicUsize,
    acknowledgements: AtomicUsize,
    certificate_checks: AtomicUsize,
}

impl Archive {
    fn new(intent: &pb::WalletAttestationRevocationIntent, jwt: &[u8], published_at: i64) -> Self {
        let publication = pb::WalletAttestationRevocationPublication::default()
            .with_intent(intent.clone())
            .with_status_list_sha256(crypto_sha2_256::digest(jwt).as_bytes().to_vec())
            .with_publication_revision(REVISION)
            .with_published_at_unix(published_at);
        let approved_claims = encode_wallet_attestation_revocation_publication(&publication)
            .expect("valid fixture claims");
        Self {
            receipt: pb::WalletAttestationRevocationReceipt::default()
                .with_publication(publication)
                .with_provider_authentication(PROOF.to_vec()),
            jwt: Zeroizing::new(jwt.to_vec()),
            approved_claims,
            may_verify_acknowledgement: true,
            signer: SIGNER_KEY,
            reads: AtomicUsize::new(0),
            acknowledgements: AtomicUsize::new(0),
            certificate_checks: AtomicUsize::new(0),
        }
    }

    fn publication(&self) -> &pb::WalletAttestationRevocationPublication {
        self.receipt
            .publication
            .as_option()
            .expect("fixture publication")
    }

    fn verify(
        &self,
        expected: &pb::WalletAttestationRevocationIntent,
        receipt: &pb::WalletAttestationRevocationReceipt,
    ) -> WalletAttestationRevocationResult<()> {
        let freshness = TokenStatusListFreshnessPolicy { max_age_secs: 60 };
        NativeWalletAttestationRevocationReceiptVerifier::new(PROVIDER, self, freshness)?
            .verify_wallet_attestation_revocation_receipt(expected, receipt)
    }
}

impl WalletAttestationRevocationPublicationSource for Archive {
    fn read_committed_publication(
        &self,
        expected: &pb::WalletAttestationRevocationIntent,
        publication_revision: NonZeroU64,
        maximum_status_list_bytes: usize,
    ) -> WalletAttestationRevocationResult<CommittedWalletAttestationRevocationPublication> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        assert_eq!(
            maximum_status_list_bytes,
            MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES
        );
        if self.publication().intent.as_option() != Some(expected)
            || self.publication().publication_revision != publication_revision.get()
        {
            return Err(unverified());
        }
        Ok(CommittedWalletAttestationRevocationPublication {
            receipt: self.receipt.clone(),
            status_list_jwt: self.jwt.clone(),
        })
    }

    fn verify_acknowledgement(
        &self,
        acknowledgement: WalletAttestationRevocationAcknowledgement<'_>,
    ) -> WalletAttestationRevocationResult<()> {
        self.acknowledgements.fetch_add(1, Ordering::Relaxed);
        assert_eq!(acknowledgement.provider_trust_source_id, &PROVIDER);
        assert_eq!(
            acknowledgement.signature_domain,
            "type.googleapis.com/reallyme.wallet.v1.WalletAttestationRevocationPublication"
        );
        assert_eq!(
            i64::try_from(acknowledgement.published_at_unix),
            Ok(self.publication().published_at_unix)
        );
        if !self.may_verify_acknowledgement
            || acknowledgement.provider_authentication != PROOF
            || acknowledgement.publication_claims != self.approved_claims.as_slice()
        {
            return Err(unverified());
        }
        Ok(())
    }

    fn verify_status_list_signer(
        &self,
        provider_trust_source_id: &[u8; 32],
        status_list_uri: &str,
        chain: &[Vec<u8>],
        published_at_unix: u64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        self.certificate_checks.fetch_add(1, Ordering::Relaxed);
        assert_eq!(provider_trust_source_id, &PROVIDER);
        assert_eq!(
            i64::try_from(published_at_unix),
            Ok(self.publication().published_at_unix)
        );
        let target = self.publication().intent.as_option()?.target.as_option()?;
        assert_eq!(status_list_uri, target.status_list_uri.as_str());
        let [leaf] = chain else { return None };
        (leaf.as_slice() == CERTIFICATE).then(|| Zeroizing::new(self.signer.to_vec()))
    }
}

#[test]
fn authenticates_original_archived_revocation_at_its_trusted_publication_time() {
    let attempt = intent(URI, 0);
    let archive = Archive::new(&attempt, STATUS_LIST.as_bytes(), PUBLISHED);
    assert_eq!(archive.verify(&attempt, &archive.receipt), Ok(()));
    for count in [
        &archive.reads,
        &archive.acknowledgements,
        &archive.certificate_checks,
    ] {
        assert_eq!(count.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn refuses_other_provider_attempt_revision_and_acknowledgement() {
    let attempt = intent(URI, 0);
    let archive = Archive::new(&attempt, STATUS_LIST.as_bytes(), PUBLISHED);
    let other = NativeWalletAttestationRevocationReceiptVerifier::new(
        [8; 32],
        &archive,
        TokenStatusListFreshnessPolicy::default(),
    )
    .expect("other provider");
    assert_eq!(
        other.verify_wallet_attestation_revocation_receipt(&attempt, &archive.receipt),
        Err(unverified())
    );
    let another_attempt = attempt.clone().with_idempotency_key(vec![9; 32]);
    assert_eq!(
        archive.verify(&another_attempt, &archive.receipt),
        Err(unverified())
    );
    assert_eq!(archive.reads.load(Ordering::Relaxed), 0);

    let updated_receipt = archive
        .receipt
        .clone()
        .with_provider_authentication(vec![9]);
    let other_revision = archive.receipt.clone().with_publication(
        archive
            .publication()
            .clone()
            .with_publication_revision(REVISION + 1),
    );
    for substituted in [updated_receipt, other_revision] {
        assert_eq!(archive.verify(&attempt, &substituted), Err(unverified()));
    }
    assert_eq!(archive.acknowledgements.load(Ordering::Relaxed), 0);
}

#[test]
fn requires_authenticated_acknowledgement_and_exact_bounded_jwt_bytes() {
    let attempt = intent(URI, 0);
    let mut archive = Archive::new(&attempt, STATUS_LIST.as_bytes(), PUBLISHED);
    archive.may_verify_acknowledgement = false;
    assert_eq!(
        archive.verify(&attempt, &archive.receipt),
        Err(unverified())
    );
    assert_eq!(archive.certificate_checks.load(Ordering::Relaxed), 0);
    archive.may_verify_acknowledgement = true;
    archive.jwt.push(b'A');
    assert_eq!(
        archive.verify(&attempt, &archive.receipt),
        Err(unverified())
    );
    archive
        .jwt
        .resize(MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES + 1, b'A');
    assert_eq!(
        archive.verify(&attempt, &archive.receipt),
        Err(unverified())
    );
    assert_eq!(archive.acknowledgements.load(Ordering::Relaxed), 1);
    assert_eq!(archive.certificate_checks.load(Ordering::Relaxed), 0);
}

#[test]
fn signed_list_must_cover_the_exact_uri_and_invalid_entry_at_publication_time() {
    for (uri, index, published_at) in [
        (URI, 1, PUBLISHED),      // Valid
        (URI, 2, PUBLISHED),      // Suspended
        (URI, 8, PUBLISHED),      // Outside the packed status list
        (URI, 0, PUBLISHED + 60), // Stale when published
        ("https://wallet-provider.example/other", 0, PUBLISHED),
    ] {
        let attempt = intent(uri, index);
        let archive = Archive::new(&attempt, STATUS_LIST.as_bytes(), published_at);
        assert_eq!(
            archive.verify(&attempt, &archive.receipt),
            Err(unverified())
        );
        assert_eq!(archive.certificate_checks.load(Ordering::Relaxed), 1);
    }

    let attempt = intent(URI, 0);
    let mut archive = Archive::new(&attempt, STATUS_LIST.as_bytes(), PUBLISHED);
    archive.signer[0] = 0x02; // Opposite point is a valid key and cannot verify this JWS.
    assert_eq!(
        archive.verify(&attempt, &archive.receipt),
        Err(unverified())
    );
}
