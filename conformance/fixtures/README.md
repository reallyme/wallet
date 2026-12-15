# Conformance Fixtures

Fixtures are stable, synthetic inputs grouped by Wallet responsibility. They
contain no production identities, credentials, keys, or endpoints. Some describe
expected checks rather than complete wire-valid credentials or executed runs.

| Directory | Contents |
| --- | --- |
| `credentials` | PID SD-JWT VC and mdoc record inputs |
| `issuers` | OpenID4VCI metadata and credential offers |
| `lifecycle` | Issuance stages, contact delivery, and Wallet Unit lifecycle evidence |
| `relying-parties` | Presentation requests and registration/entitlement inputs |
| `trust` | QTSP decision and status-list inputs |
| `wallets` | Wallet unit attestation and SDK ownership inputs |
| [`eudi-reference`](eudi-reference/README.md) | Expected checks for pinned reference-wallet runs |

Shared operation, provider, key-storage, and ProtoJSON wire vectors live in
[`vectors/`](../../vectors/README.md).
