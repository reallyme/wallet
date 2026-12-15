#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { existsSync, readFileSync, readdirSync } from "node:fs";
import { MANUAL_EUDI_WORKFLOW_PATH, verifyManualEudiWorkflow } from "./verify_manual_eudi_workflow.mjs";

const workflowPaths = Object.freeze({
  fuzz: ".github/workflows/fuzz.yml",
  fuzzChecks: ".github/workflows/fuzz-checks.yml",
  policy: ".github/workflows/release-readiness.yml",
  ci: ".github/workflows/ci.yml",
  protobuf: ".github/workflows/protobuf-ci.yml",
  repositorySecurity: ".github/workflows/repository-security.yml",
  repositoryPrivacy: ".github/workflows/repository-privacy.yml",
  rust: ".github/workflows/rust-ci.yml",
  secretScan: ".github/workflows/secret-scan.yml",
  preflight: ".github/workflows/crates-package-preflight.yml",
  release: ".github/workflows/crates-release.yml",
  manualEudi: MANUAL_EUDI_WORKFLOW_PATH,
});

const fail = (reason) => {
  process.stderr.write(`CI lane ownership check failed: ${reason}\n`);
  process.exit(1);
};

const workflows = Object.fromEntries(
  Object.entries(workflowPaths).map(([name, path]) => {
    if (!existsSync(path)) {
      fail(`${path} is missing`);
    }
    return [name, readFileSync(path, "utf8")];
  }),
);
const publicEvidenceRepositories = new Set(["wallet", "release-readiness"]);
// Public source checks must remain runnable with the ordinary read-only token.
// Only the reviewed manual caller may execute the external conformance plan.
for (const path of readdirSync(".github/workflows")) {
  if (!/\.ya?ml$/u.test(path)) continue;
  const workflowPath = `.github/workflows/${path}`;
  const source = readFileSync(workflowPath, "utf8");
  for (const match of source.matchAll(/^ +PUBLICATION_PATH: ([^\r\n]+)$/gmu)) {
    const literal = match[1].replace(/\$\{\{[^\r\n}]+\}\}/gu, "");
    if (/[*?\[\]{}]/u.test(literal)) fail("public CI must use literal publication files or directories");
  }
  if (workflowPath === MANUAL_EUDI_WORKFLOW_PATH) {
    try {
      verifyManualEudiWorkflow(source);
    } catch {
      fail("public CI must keep hosted EUDI conformance pinned, read-only, and manual-only");
    }
  } else if (/identity[-_]conformance/iu.test(source)) {
    fail("public CI must keep Identity Conformance in its reviewed manual lane");
  }
  if (/generate_wallet_taxonomy_evidence/iu.test(source)) {
    fail("public CI must not require the private coverage generator");
  }
  for (const [, repository] of source.matchAll(/\brepository:\s*["']?reallyme\/([a-z0-9_.-]+)(?:[\s"']|$)/giu)) {
    const name = repository.toLowerCase();
    if (name === "identity-conformance" && workflowPath === MANUAL_EUDI_WORKFLOW_PATH) continue;
    if (!publicEvidenceRepositories.has(name)) {
      fail("public CI must use reviewed ReallyMe repositories");
    }
  }
}
const localGate = readFileSync("scripts/check_security_gates.sh", "utf8");

const requireText = (source, expected, reason) => {
  if (!source.includes(expected)) fail(reason);
};

const rejectText = (source, forbidden, reason) => {
  if (source.includes(forbidden)) fail(reason);
};

const requireCount = (source, needle, expected, reason) => {
  const actual = source.split(needle).length - 1;
  if (actual !== expected) fail(`${reason}; expected ${expected}, found ${actual}`);
};

for (const name of ["rust", "fuzzChecks", "protobuf", "policy"]) {
  requireText(
    workflows[name],
    "workflow_call:",
    `${name} must expose the canonical reusable CI lane`,
  );
}

for (const required of [
  "cargo check --locked --workspace --all-features",
  "cargo clippy --locked --workspace --all-targets --all-features -- -D warnings",
  "cargo nextest run --locked --workspace --no-default-features --features native",
  "cargo +1.100.1 test --locked --workspace --all-features",
  "cargo doc --locked --workspace --no-deps --all-features",
  "node scripts/check_rust_release_policy.mjs --check-wasm",
  "node scripts/check_rust_release_policy.mjs --check-msrv",
  "node scripts/check_rust_package_surfaces.mjs",
  "node scripts/check-published-semver.mjs",
  "node scripts/publish-crates-in-order.mjs inspect",
  "node --test scripts/*.test.mjs",
  "cargo +1.100.1 deny --locked --workspace --all-features --config deny.toml check advisories licenses sources",
  "cargo deny --locked check bans",
  "cargo deny --locked --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check",
  "scripts/audit_committed_lockfiles.sh",
]) {
  requireCount(workflows.rust, required, 1, `Rust CI must own ${required} exactly once`);
}
const packageJob = /^ {2}package-archives:\n(?:(?!^ {2}[A-Za-z_][\w-]*:)[\s\S])*/mu.exec(workflows.rust)?.[0];
if (packageJob === undefined) fail("Rust CI must inspect normalized crate archives");
requireText(packageJob, "fetch-depth: 0", "package inspection needs complete history for the strict privacy gate");
requireText(workflows.rust, "RUSTFLAGS: -Dwarnings", "Rust CI must deny compiler warnings");
requireText(workflows.rust, "RUSTDOCFLAGS: -Dwarnings", "Rust CI must deny rustdoc warnings");
requireText(
  workflows.rust,
  "tool: cargo-nextest@0.9.154",
  "Rust CI must install its pinned nextest version",
);

for (const command of [
  "buf lint",
  "scripts/regenerate_wallet_proto.sh",
  "node scripts/check_schema_source_lock.mjs",
  "node scripts/check_wallet_schema_breaking.mjs",
  "node --test scripts/regenerate_wallet_proto.test.mjs",
  "node scripts/check-proto-first-boundaries.mjs",
]) {
  requireText(workflows.protobuf, command, `protobuf CI is missing ${command}`);
  rejectText(workflows.rust, command, `Rust CI duplicates protobuf-owned command: ${command}`);
}
requireText(workflows.protobuf, "github_token: ${{ github.token }}", "Buf setup must use the scoped read token to avoid shared anonymous rate limits");
for (const command of ["cargo check", "cargo test", "cargo clippy", "cargo build"]) {
  rejectText(
    workflows.protobuf,
    command,
    `protobuf CI must not duplicate Rust workspace compilation: ${command}`,
  );
}

requireText(workflows.ci, "Required CI", "canonical CI must expose its fail-closed required gate");
requireText(workflows.fuzzChecks, "Verify fuzz lockfile is current", "the smoke lane must validate its lockfile");
requireText(workflows.fuzzChecks, "WALLET_FUZZ_BINARY_DIRECTORY: fuzz-binaries", "the smoke runner must receive its staged executable directory");
requireText(workflows.fuzzChecks, 'cp "fuzz/target/${host_target}/release/${fuzz_target}" "fuzz-binaries/${fuzz_target}"', "the smoke lane must stage the compiled fuzz targets before execution");
requireText(workflows.fuzz, "workflow_dispatch:", "release fuzz campaigns must remain manually dispatchable");
requireCount(
  workflows.fuzz,
  "cargo +nightly-2026-11-16 fuzz build",
  1,
  "fuzz targets must be built once",
);
requireText(
  workflows.fuzz,
  "cargo +nightly-2026-11-16 metadata --locked --manifest-path fuzz/Cargo.toml",
  "fuzz CI must validate its committed lockfile",
);
requireText(
  workflows.fuzz,
  "fuzz-executables-${{ github.sha }}",
  "fuzz binaries must be immutable per commit",
);
requireText(
  workflows.fuzz,
  "WALLET_FUZZ_RUNS: \"16\"",
  "PR and push fuzz smoke must use a bounded corpus",
);
requireText(
  workflows.fuzz,
  "matrix:\n        target:",
  "scheduled fuzzing must isolate targets in a matrix",
);
for (const target of ["wallet_proto_decode", "wallet_proto_json", "wallet_identifier", "wallet_state_machine"]) {
  requireCount(
    workflows.fuzz,
    `          - ${target}`,
    1,
    `scheduled fuzzing must include ${target}`,
  );
}
requireText(
  workflows.fuzz,
  "scripts/run-fuzz-smoke.sh",
  "fuzz CI must use the validated runner",
);

requireText(
  workflows.secretScan,
  "scripts/run-gitleaks.sh",
  "secret scanning must use the checksummed gitleaks runner",
);
requireText(
  workflows.secretScan,
  "fetch-depth: 0",
  "secret scanning must inspect complete history",
);
rejectText(
  workflows.secretScan,
  "go install",
  "secret scanning must not build an unreviewed scanner",
);
requireText(
  workflows.repositorySecurity,
  "private-vulnerability-reporting",
  "repository security CI must enforce private vulnerability reporting",
);
for (const required of [
  "  pull_request:", "  push:", "  merge_group:", "fetch-depth: 0", "persist-credentials: false",
  "python3 -B scripts/check_repository_privacy.py --worktree --history HEAD",
]) {
  requireText(workflows.repositoryPrivacy, required, "repository privacy CI must cover every publication ref");
}
for (const forbidden of ["paths:", "paths-ignore:", "branches:", "tags:", "continue-on-error:"]) {
  rejectText(workflows.repositoryPrivacy, forbidden, "repository privacy CI must not skip ref or path classes");
}
requireText(localGate, "python3 -B scripts/check_repository_privacy.py --worktree --history HEAD", "local security checks must enforce repository privacy");
requireText(
  localGate,
  String.raw`RELEASE_READINESS_PUBLIC_REPO=true \
  npm exec`,
  "local release readiness must validate the public CI lane configuration",
);

requireText(
  workflows.preflight,
  "workflow_dispatch:",
  "release preflight must be manually initiated",
);
requireText(
  workflows.preflight,
  "node scripts/write_release_attestation.mjs",
  "release preflight must produce reviewed evidence",
);
requireText(
  workflows.preflight,
  "jq -er '.crates[].file' release-attestation/crates-preflight.json",
  "release preflight must preserve the exact reviewed crate archives",
);
requireText(
  workflows.preflight,
  "actions/attest-build-provenance@",
  "release preflight must cryptographically attest its evidence",
);
requireText(
  workflows.release,
  "RELEASE_ATTESTATION_CRATE_DIRECTORY:",
  "release must verify downloaded reviewed archives",
);
requireText(
  workflows.release,
  "REVIEWED_CRATE_DIRECTORY:",
  "release must publish the exact reviewed archives",
);

requireCount(
  localGate,
  "scripts/audit_committed_lockfiles.sh",
  1,
  "the local gate must audit every committed Cargo lockfile once",
);
requireCount(
  localGate,
  "node scripts/check_rust_release_policy.mjs --check-wasm",
  1,
  "the local gate must check the bounded Wasm participant set once",
);

process.stdout.write("CI lanes match the reviewed publication and security contract\n");
