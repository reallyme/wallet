// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::time::Duration;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;
use std::time::Instant;

use crypto_core::MacAlgorithm;
use crypto_hmac::{authenticate, verify, HmacKey};
use reallyme_wallet_lifecycle::wallet_execution_input_commitment;
use reqwest::blocking::Client;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use super::super::{
    dispatch_and_record, ConfirmedPresentation, PendingPresentation, PresentationAcceptanceLookup,
    PresentationDispatch, PresentationReservation,
};
use super::{
    audit_rejected, authorization, fence, refused, time, Cell, Clock, Log, NonEmptyIdentifier,
    PresentationExecutionError, PresentationExecutionErrorReason as Reason,
    PresentationExecutionResult, TransactionLogEntry, TransactionLogEntryId, TransactionPurpose,
    WalletExecutionAuthorization,
};

const BODY: &[u8] = b"response=synthetic-presentation";
const TIMEOUT: Duration = Duration::from_secs(5);
const BINDING_BYTES: usize = 64;
const RECEIPT_BYTES: usize = BINDING_BYTES + crypto_hmac::HMAC_SHA256_TAG_LENGTH;
const RECEIPT_DOMAIN: &[u8] = b"wallet presentation acceptance integration peer";
const PEER_KEY: [u8; 32] = [0x69; 32];

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("presentation: {0}")]
    Wallet(#[from] PresentationExecutionError),
    #[error("peer I/O: {0}")]
    Io(#[from] io::Error),
    #[error("execution authority fixture: {0}")]
    Authority(#[from] reallyme_wallet_lifecycle::WalletExecutionError),
    #[error("transaction log fixture: {0}")]
    Audit(#[from] reallyme_wallet_storage::StorageError),
    #[error("unexpected client configuration")]
    Client,
    #[error("peer did not see exactly one post followed by one lookup")]
    Peer,
    #[error("unexpected HTTP request line")]
    RequestLine,
    #[error("missing expected HTTP binding headers")]
    RequestBinding,
    #[error("presentation disposition was unexpected")]
    Disposition,
}

#[test]
fn a_peer_that_durably_accepts_then_drops_the_http_reply_is_reconciled_by_lookup(
) -> Result<(), TestError> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let origin = format!("http://{}", listener.local_addr()?);
    let endpoint = Zeroizing::new(format!("{origin}/submit"));
    let authority = fence(1)?;
    let clock = Clock(Cell::new(time(3)?));
    let base = authorization(1)?;
    let input = wallet_execution_input_commitment(&[&[0x19; 32], endpoint.as_bytes(), BODY])
        .map_err(|_| refused())?;
    let authorization = WalletExecutionAuthorization::new(
        base.wallet().clone(),
        base.generation(),
        base.kind(),
        *base.operation_id(),
        input,
    )
    .map_err(|_| refused())?;
    let body_hash = crypto_sha2_256::digest(BODY);
    let mut binding = Zeroizing::new([0u8; BINDING_BYTES]);
    binding[..32].copy_from_slice(authorization.operation_id());
    binding[32..].copy_from_slice(authorization.input_commitment());
    let accept_post = binding.clone();
    let peer =
        thread::spawn(move || run_peer(listener, &accept_post, body_hash.as_bytes(), || Ok(())));

    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(TIMEOUT)
        .build()
        .map_err(|_| TestError::Client)?;
    let pending = PendingPresentation {
        entry: audit_entry()?,
        authorization,
        endpoint,
    };
    let dispatch = dispatch_and_record(
        pending,
        PresentationReservation::Fenced(&authority),
        &clock,
        time(1)?..time(10)?,
        |_, _| Ok(None),
        |authorization, endpoint| {
            assert!(authority.reserved.get());
            client
                .post(endpoint)
                .header("content-type", "application/x-www-form-urlencoded")
                .header("x-operation-id", encode(authorization.operation_id()))
                .header(
                    "x-input-commitment",
                    encode(authorization.input_commitment()),
                )
                .body(BODY)
                .send()
                .map_err(|_| PresentationExecutionError::new(Reason::TransportUncertain))
                .map(|_| ())
        },
    )?;
    let PresentationDispatch::Uncertain(pending, error) = dispatch else {
        return Err(TestError::Disposition);
    };
    assert_eq!(error.reason, Reason::TransportUncertain);
    assert!(authority.reserved.get());
    assert!(!authority.completed.get());
    clock.0.set(time(11)?);

    let mut log = Log {
        entry: None,
        lose_response: true,
        reject: false,
    };
    let mut lookup = HttpLookup {
        client,
        origin,
        key: HmacKey::from_slice(&PEER_KEY).map_err(|_| TestError::Peer)?,
    };
    let accepted = pending
        .reconcile(&mut lookup, &authority, &mut log)?
        .ok_or(TestError::Disposition)?;
    assert_eq!(accepted.as_slice(), binding.as_slice());
    assert!(authority.completed.get());
    let entry = log.entry.as_ref().ok_or(TestError::Disposition)?;
    assert_eq!(entry.sequence, 1);
    assert_eq!(entry.occurred_at, time(3)?);
    reallyme_wallet_log::validate_transaction_log_entry(entry).map_err(|_| audit_rejected())?;
    peer.join().map_err(|_| TestError::Peer)??;
    Ok(())
}

#[test]
fn absent_and_unrelated_acceptance_leave_the_audit_and_reservation_open() -> Result<(), TestError> {
    struct Unrelated(bool);
    impl PresentationAcceptanceLookup<Zeroizing<Vec<u8>>> for Unrelated {
        fn lookup_accepted(
            &mut self,
            _: &str,
            authorization: &WalletExecutionAuthorization,
        ) -> PresentationExecutionResult<Option<ConfirmedPresentation<Zeroizing<Vec<u8>>>>>
        {
            Ok(self.0.then(|| {
                ConfirmedPresentation::new(
                    *authorization.operation_id(),
                    [0x77; 32],
                    Zeroizing::new(Vec::new()),
                )
            }))
        }
    }
    let authority = fence(1)?;
    let pending = PendingPresentation {
        entry: audit_entry()?,
        authorization: authorization(1)?,
        endpoint: Zeroizing::new(String::from("https://verifier.example/submit")),
    };
    let clock = Clock(Cell::new(time(3)?));
    let attempt = dispatch_and_record::<()>(
        pending,
        PresentationReservation::Fenced(&authority),
        &clock,
        time(1)?..time(10)?,
        |_, _| Ok(None),
        |_, _| Err(PresentationExecutionError::new(Reason::TransportUncertain)),
    )?;
    let PresentationDispatch::Uncertain(pending, _) = attempt else {
        return Err(TestError::Disposition);
    };
    let mut log = Log {
        entry: None,
        lose_response: false,
        reject: false,
    };
    assert!(pending
        .reconcile(&mut Unrelated(false), &authority, &mut log)?
        .is_none());
    assert!(matches!(
        pending.reconcile(&mut Unrelated(true), &authority, &mut log),
        Err(error) if error.reason == Reason::AcceptanceBindingMismatch
    ));
    assert!(log.entry.is_none());
    assert!(!authority.completed.get());
    Ok(())
}

pub(super) struct HttpLookup {
    client: Client,
    origin: String,
    key: HmacKey,
}

impl HttpLookup {
    pub(super) fn for_test_peer(
        client: Client,
        origin: String,
    ) -> PresentationExecutionResult<Self> {
        let key = HmacKey::from_slice(&PEER_KEY).map_err(|_| refused())?;
        Ok(Self {
            client,
            origin,
            key,
        })
    }
}

impl PresentationAcceptanceLookup<Zeroizing<Vec<u8>>> for HttpLookup {
    fn lookup_accepted(
        &mut self,
        endpoint: &str,
        authorization: &WalletExecutionAuthorization,
    ) -> PresentationExecutionResult<Option<ConfirmedPresentation<Zeroizing<Vec<u8>>>>> {
        let rejected = || PresentationExecutionError::new(Reason::AcceptanceRejected);
        if endpoint != format!("{}/submit", self.origin) {
            return Err(rejected());
        }
        let response = self
            .client
            .get(format!("{}/status", self.origin))
            .header("x-operation-id", encode(authorization.operation_id()))
            .send()
            .map_err(|_| rejected())?;
        if !response.status().is_success() {
            return Ok(None);
        }
        let mut bytes = Zeroizing::new([0u8; RECEIPT_BYTES]);
        let mut response = response;
        response
            .read_exact(bytes.as_mut())
            .map_err(|_| rejected())?;
        if response.read(&mut [0u8; 1]).map_err(|_| rejected())? != 0 {
            return Err(rejected());
        }
        let (binding, signature) = bytes.split_at(BINDING_BYTES);
        verify(
            MacAlgorithm::HmacSha256,
            &self.key,
            &transcript(binding),
            signature,
        )
        .map_err(|_| rejected())?;
        let (operation, input) = binding.split_at(32);
        Ok(Some(ConfirmedPresentation::new(
            operation.try_into().map_err(|_| rejected())?,
            input.try_into().map_err(|_| rejected())?,
            Zeroizing::new(binding.to_vec()),
        )))
    }
}

fn run_peer(
    listener: TcpListener,
    binding: &[u8; BINDING_BYTES],
    expected_body: &[u8; 32],
    after_accept: impl FnOnce() -> Result<(), TestError>,
) -> Result<(), TestError> {
    run_peer_for_body(listener, binding, BODY.len(), expected_body, after_accept)
}

pub(super) fn replay_peer_for_presentation(
    listener: TcpListener,
    authorization: &WalletExecutionAuthorization,
    body: &[u8],
) -> std::thread::JoinHandle<PresentationExecutionResult<()>> {
    let mut binding = Zeroizing::new([0u8; BINDING_BYTES]);
    binding[..32].copy_from_slice(authorization.operation_id());
    binding[32..].copy_from_slice(authorization.input_commitment());
    let length = body.len();
    let digest = crypto_sha2_256::digest(body).into_bytes();
    thread::spawn(move || {
        run_peer_for_body(listener, &binding, length, &digest, || Ok(())).map_err(|_| refused())
    })
}

fn run_peer_for_body(
    listener: TcpListener,
    binding: &[u8; BINDING_BYTES],
    length: usize,
    expected_body: &[u8; 32],
    after_accept: impl FnOnce() -> Result<(), TestError>,
) -> Result<(), TestError> {
    let mut ledger = NamedTempFile::new()?;
    let mut submission = accept(&listener)?;
    let (operation, input) = binding.split_at(32);
    {
        let mut request = BufReader::new(&mut submission);
        require_request(
            &mut request,
            "POST /submit HTTP/1.1",
            operation,
            Some(input),
        )?;
        let mut received = Zeroizing::new(vec![0u8; length]);
        request.read_exact(received.as_mut())?;
        assert_eq!(
            crypto_sha2_256::digest(&received[..]).as_bytes(),
            expected_body
        );
    }
    ledger.write_all(binding)?;
    ledger.as_file().sync_all()?;
    after_accept()?;
    match submission.shutdown(Shutdown::Both) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotConnected => {
            // A killed client has already closed its side of the socket.
        }
        Err(error) => return Err(error.into()),
    }
    drop(submission);

    let mut lookup = accept(&listener)?;
    require_request(
        &mut BufReader::new(&mut lookup),
        "GET /status HTTP/1.1",
        operation,
        None,
    )?;
    let mut accepted = Zeroizing::new([0u8; BINDING_BYTES]);
    File::open(ledger.path())?.read_exact(accepted.as_mut())?;
    let key = HmacKey::from_slice(&PEER_KEY).map_err(|_| TestError::Peer)?;
    let tag = authenticate(
        MacAlgorithm::HmacSha256,
        &key,
        &transcript(accepted.as_slice()),
    )
    .map_err(|_| TestError::Peer)?;
    write!(
        lookup,
        "HTTP/1.1 200 OK\r\nContent-Length: {RECEIPT_BYTES}\r\nConnection: close\r\n\r\n"
    )?;
    lookup.write_all(accepted.as_slice())?;
    lookup.write_all(tag.as_bytes())?;
    Ok(())
}

fn accept(listener: &TcpListener) -> io::Result<TcpStream> {
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // BSD sockets can inherit nonblocking mode from the listener.
                // Use bounded blocking reads for the request and receipt exchange.
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                return Ok(stream);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && start.elapsed() < TIMEOUT =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error),
        }
    }
}

fn require_request(
    reader: &mut impl BufRead,
    request_line: &str,
    operation: &[u8],
    input: Option<&[u8]>,
) -> Result<(), TestError> {
    // The peer exists only to introduce a deterministic reply loss at the socket.
    let mut line = Zeroizing::new(String::new());
    reader.read_line(&mut line)?;
    if line.trim_end() != request_line {
        return Err(TestError::RequestLine);
    }
    let expected_operation = encode(operation);
    let expected_input = input.map(encode);
    let mut has_operation = false;
    let mut has_input = input.is_none();
    for _ in 0..32 {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Err(TestError::Peer);
        }
        if line.as_str() == "\r\n" {
            return if has_operation && has_input {
                Ok(())
            } else {
                Err(TestError::RequestBinding)
            };
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("x-operation-id") {
                has_operation = value.trim() == expected_operation;
            }
            if name.eq_ignore_ascii_case("x-input-commitment") {
                has_input = Some(value.trim()) == expected_input.as_deref();
            }
        }
    }
    Err(TestError::RequestBinding)
}

fn transcript(binding: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut data = Zeroizing::new(RECEIPT_DOMAIN.to_vec());
    data.extend_from_slice(binding);
    data
}

pub(super) fn encode(bytes: &[u8]) -> String {
    reallyme_codec::base64url::bytes_to_base64url(bytes)
}

fn audit_entry() -> PresentationExecutionResult<TransactionLogEntry> {
    Ok(TransactionLogEntry {
        id: TransactionLogEntryId::try_from("operation-1").map_err(|_| audit_rejected())?,
        purpose: TransactionPurpose::Presentation,
        relying_party_id: Some(
            NonEmptyIdentifier::try_from("verifier").map_err(|_| audit_rejected())?,
        ),
        disclosed_attributes: Vec::new(),
        occurred_at: time(1)?,
        sequence: 0,
        previous_entry_hash: [0; 32],
        entry_hash: [0; 32],
    })
}

#[path = "presentation_recovery_crash_tests.rs"]
mod crash;
