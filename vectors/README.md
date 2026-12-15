# Wallet interoperability vectors

This directory is the canonical source of Wallet operation, provider,
key-storage, and ProtoJSON vectors. Rust and downstream Swift, Kotlin, and
TypeScript bindings can use them without depending on a crate-relative layout.

`manifest.json` pins each vector by SHA-256. The copies in
`crates/proto/tests/fixtures` and `crates/proto-codec/tests/fixtures/proto`
let published crates test the same contract in isolation. Release-readiness
checks require byte-for-byte parity. The ProtoJSON cases also seed
`fuzz/corpus/wallet_proto_json`.

Accepted and malicious ProtoJSON cases define expected decoding behavior.
Provider vector fields use exact key/value encodings. Reject missing, duplicate,
unknown or malformed fields. Consumers must preserve rejection of duplicate keys, unknown fields and enums,
and non-canonical shapes. Encoding parity does not by itself establish runtime
authorization or provider durability.

Run `node scripts/regenerate_wallet_protojson_fixtures.mjs --check` to verify
the ProtoJSON vectors and their copies against the v1 schemas with Buf.
Omit `--check` to regenerate the fixtures. The generator converts valid
text-format messages through the schema and mutates those outputs for the
negative cases. Update the manifest digests if the canonical bytes change.
