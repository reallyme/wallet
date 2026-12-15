# Rust dependency maintenance

Use the toolchain pinned in [rust-toolchain.toml](../../rust-toolchain.toml).
The workspace and fuzz lockfiles pin the source and checksum of every external
dependency. Treat protocol, SSI, Crypto and Buffa updates as a cohort so
generated messages retain a single compatible package identity.

Update each lockfile through Cargo. Review dependency, feature, source and
license changes before running the security gate. If an upstream requirement
prevents a transitive update, record the exact constraint in the applicable
dependency policy and retain advisory coverage.

```sh
cargo update
cargo update --manifest-path fuzz/Cargo.toml
scripts/check_security_gates.sh
```

Package preflight verifies sibling provenance and imported schema bytes against
registry archives. Use a checkout without local Cargo overrides to verify the
release graph.
