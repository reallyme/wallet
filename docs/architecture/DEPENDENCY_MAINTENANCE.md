# Rust dependency maintenance

The Wallet 0.2.1 release candidate uses Rust 1.100.1 for maintainer builds and
retains Rust 1.100 as its public MSRV. CI tests every public crate with Rust
1.100.0 and tests the complete workspace with Rust 1.100.1. Registry versions
and constraints below were checked on 2 December 2026.

## Dependency cohort

Both the workspace and standalone fuzz lockfiles use the following cohort.
The generated Protocol Buffer contracts must retain one compatible package
identity across Wallet, OpenID, SSI, Crypto, and ZK.

| Dependency group | Version | Source |
| --- | --- | --- |
| Crypto facade and components | 0.5.1 | crates.io |
| Codec facade and components | 0.4.7 | crates.io |
| ReallyMe Buffa runtime and generators | 0.1.3 | crates.io |
| SSI, credential, trust, disclosure, profile and compression crates | 0.8.0 | crates.io |
| JOSE | 0.8.0 | crates.io |
| COSE | 0.5.1 | crates.io |
| ZK API | 0.4.1 | crates.io |
| OpenID4VCI and OpenID4VP crates | 0.4.0 | crates.io |

ZK 0.4.1 is published and selected from the registry in both lockfiles,
verified on 3 December 2026. Its
published source commit is `7e87b4cda5b886988f606b0ba734c48ee80bd20b`.
No ZK checkout is required for registry verification.

OpenID4VCI and OpenID4VP 0.4.0 are published and selected from the registry
in both lockfiles. Their source pins and imported schema hashes are bound to
the published clean commits. Release qualification requires registry-only
external dependencies and verifies each archive against its recorded checksum.

The direct third-party requirements select their latest compatible stable
releases, including Zeroize 1.9.2. SHA-1 0.11.0 remains limited to the
standards-defined Apple PassKit manifest. Both lockfiles advance all compatible
transitive releases. Obsolete duplicate-version exemptions are removed from
both Cargo Deny policies; security advisory ignores remain empty.

## Transitive stable-version limits

The table lists locked versions for which a newer stable release is outside
an upstream requirement, together with the inherited SLH-DSA prerelease.
Updating these entries requires a compatible upstream release or a separately
reviewed replacement. A forced lockfile substitution cannot satisfy these
requirements. The fuzz graph omits dependencies used only by HTTP, rendering
or other workspace features.

| Package | Locked | Newest stable | Requiring upstream constraints |
| --- | --- | --- | --- |
| `allocator-api2` | 0.2.22 | 0.4.0 | `hashbrown 0.17.2` `^0.2.9` |
| `asn1-rs-derive` | 0.6.0 | 0.7.0 | `asn1-rs 0.7.2` `^0.6` |
| `asn1-rs-impl` | 0.2.0 | 0.3.0 | `asn1-rs 0.7.2` `^0.2` |
| `base-x` | 0.2.11 | 0.3.0 | `multibase 0.9.3` `^0.2.7` |
| `const-str` | 0.4.3 | 1.1.0 | `base256emoji 1.0.2` `^0.4.3` |
| `constant_time_eq` | 0.4.2 | 0.6.2 | `blake2b_simd 1.0.5` `^0.4.2`; `blake2s_simd 1.0.5` `^0.4.2` |
| `crypto-common` | 0.1.7 | 0.2.2 | `digest 0.10.7` `^0.1.3` |
| `digest` | 0.10.7 | 0.11.3 | `ark-ff 0.6.0` `^0.10`; `ark-serialize 0.6.0` `^0.10` |
| `educe` | 0.6.0 | 0.8.2 | `ark-ec 0.6.0` `^0.6.0`; `ark-ff 0.6.0` `^0.6.0`; `ark-poly 0.6.0` `^0.6.0` |
| `generic-array` | 0.14.7 | 1.4.5 | `crypto-common 0.1.7` `=0.14.7` |
| `getrandom` | 0.2.17 | 0.4.3 | `rand_core 0.6.4` `^0.2`; `reallyme-crypto-poseidon2 0.5.1` `^0.2.17` |
| `itertools` | 0.14.0 | 0.15.0 | `ark-ec 0.6.0` `^0.14` |
| `matchit` | 0.8.4 | 0.9.2 | `axum 0.8.9` `=0.8.4` |
| `miniz_oxide` | 0.8.9 | 0.9.1 | `png 0.18.1` `^0.8` |
| `nom` | 7.1.3 | 8.0.0 | `asn1-rs 0.7.2` `^7.0`; `der-parser 10.0.0` `^7.0`; `rusticata-macros 4.1.0` `^7.0`; `x509-parser 0.18.1` `^7.0` |
| `num-bigint` | 0.4.8 | 0.5.1 | `ark-ec 0.6.0` `^0.4`; `ark-ff 0.6.0` `^0.4`; `ark-ff-macros 0.6.0` `^0.4`; `ark-serialize 0.6.0` `^0.4`; `der-parser 10.0.0` `^0.4` |
| `r-efi` | 6.0.0 | 7.2.0 | `getrandom 0.4.3` `^6` |
| `rand` | 0.8.8 | 0.10.4 | `ark-std 0.6.0` `^0.8` |
| `rand_chacha` | 0.3.1 | 0.10.0 | `rand 0.8.8` `^0.3.0` |
| `rand_core` | 0.6.4 | 0.10.1 | `rand 0.8.8` `^0.6.0`; `rand_chacha 0.3.1` `^0.6.0` |
| `rusticata-macros` | 4.1.0 | 5.0.0 | `asn1-rs 0.7.2` `^4.0`; `der-parser 10.0.0` `^4.0`; `x509-parser 0.18.1` `^4.0` |
| `sha3` | 0.11.0 | 0.12.0 | `multihash-codetable 0.2.2` `^0.11`; `slh-dsa 0.2.0-rc.5` `^0.11` |
| `slh-dsa` | 0.2.0-rc.5 | 0.1.0 | `reallyme-crypto-slh-dsa 0.5.1` `=0.2.0-rc.5` |
| `syn` | 2.0.119 | 3.0.10 | `ark-ff-asm 0.6.0` `^2.0`; `ark-ff-macros 0.6.0` `^2.0`; `ark-serialize-derive 0.6.0` `^2.0`; `asn1-rs-derive 0.6.0` `^2.0`; `asn1-rs-impl 0.2.0` `^2.0`; `curve25519-dalek-derive 0.1.1` `^2.0.27`; `educe 0.6.0` `^2`; `match-lookup 0.1.3` `^2.0`; `multihash-derive-impl 0.1.3` `^2.0.66`; `synstructure 0.13.2` `^2`; `zerocopy-derive 0.8.66` `^2.0.46`; `zeroize_derive 1.5.0` `^2` |
| `synstructure` | 0.13.2 | 0.14.0 | `asn1-rs-derive 0.6.0` `^0.13`; `multihash-derive-impl 0.1.3` `^0.13.1` |
| `tower-http` | 0.6.11 | 0.7.1 | `reqwest 0.13.5` `^0.6.8` |
| `wasi` | 0.11.1+wasi-snapshot-preview1 | 0.14.7+wasi-0.2.4 | `getrandom 0.2.17` `^0.11`; `mio 1.2.5` `^0.11.0` |
| `windows-link` | 0.2.1 | 0.101.0 | `windows-sys 0.61.2` `^0.2.1` |
| `windows-sys` | 0.61.2 | 0.101.0 | `errno 0.3.15` `>=0.52, <0.62`; `mio 1.2.5` `^0.61`; `rustix 1.1.6` `>=0.52, <0.62`; `socket2 0.6.5` `>=0.60, <0.62`; `tempfile 3.27.0` `>=0.52, <0.62`; `tokio 1.54.1` `^0.61` |

The published Crypto SLH-DSA adapter requires `slh-dsa =0.2.0-rc.5`; the newest
stable release is 0.1.0. Replacing it with 0.1.0 would downgrade the dependency
and change the adapter API. A compatible stable upstream release is required.
Cargo Tree confirms this optional lockfile entry is inactive in Wallet's
all-feature graph across all targets. It remains covered by the security audits.

## CI and release verification

Both lockfiles pass Cargo Audit with warnings denied and Cargo Deny's advisory,
duplicate-version, license and source checks. There are no actionable security
advisories, advisory warnings or ignored advisories. All 393 distinct registry
pins across the two lockfiles match official index checksums and are not yanked.
Cargo Outdated reports no direct updates for either workspace; the incompatible
transitive releases are enumerated above.

All 846 workspace tests pass on Rust 1.100.1, with no failures or ignored
tests. The public crate set also compiles with warnings denied on Rust 1.100.0. Strict Clippy passes
for the workspace and standalone fuzz crate. All 209 tooling tests, Actionlint,
format checks and the Release Readiness 0.9.13 policy checks pass. All ten
Identity Wasm participants and all four fuzz harnesses compile. Release qualification also checks the
normalized package archives, their dependency order and packaged-source builds.

CI pins Actions by immutable commit and package tools by exact versions.
The maintained policy package is Release Readiness 0.9.13, Cargo Deny is
0.22.2, Cargo Semver Checks is 0.52.0, and Cargo Audit is 0.23.0.
The reviewed manual conformance workflow keeps its complete workflow digest;
updating tool versions does not relax its triggers, authentication or permissions.

Run dependency updates and audits for both workspaces:

```sh
cargo update
cargo update --manifest-path fuzz/Cargo.toml
cargo outdated --workspace
cargo outdated --workspace --manifest-path fuzz/Cargo.toml
scripts/audit_committed_lockfiles.sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny --locked --all-features check
cargo deny --locked --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check
```
