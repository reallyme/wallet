// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

const sha256 = (input) => createHash("sha256").update(input).digest("hex");

function candidateFixture(t) {
  const directory = mkdtempSync(join(tmpdir(), "wallet-schema-source-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const root = join(directory, "wallet");
  const scripts = join(root, "scripts");
  mkdirSync(scripts, { recursive: true });
  for (const file of ["check_schema_source_lock.mjs", "sibling_registry_provenance_core.mjs"]) {
    copyFileSync(new URL(file, import.meta.url), join(scripts, file));
  }
  const path = "proto/identity/credential/v1/credential.proto";
  const contents = 'syntax = "proto3";\n';
  const walletProto = join(root, "crates/proto", path);
  const repo = join(directory, "ssi");
  const upstreamProto = join(repo, "crates/proto", path);
  for (const file of [walletProto, upstreamProto]) {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, contents);
  }
  for (const path of ["crypto", "identity/common", "openid4vci", "openid4vp"]) {
    mkdirSync(join(root, "crates/proto/proto/reallyme", path), { recursive: true });
  }
  const baselineRoot = join(root, "crates/proto/baselines");
  const baseline = "wallet-v1.binpb";
  const descriptor = Buffer.from([0x0a, 0]);
  mkdirSync(baselineRoot);
  writeFileSync(join(baselineRoot, baseline), descriptor);
  writeFileSync(join(baselineRoot, "manifest.json"), JSON.stringify({
    schema_version: 1,
    baseline,
    sha256: sha256(descriptor),
  }));
  const git = (...args) => execFileSync("git", args, {
    cwd: repo,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
  git("init", "--quiet");
  git("add", "--", "crates");
  git("-c", "user.name=ReallyMe Technologies Limited", "-c", "user.email=tests@example.invalid",
    "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
    "commit", "--quiet", "-m", "Add credential schema fixture");
  const source = {
    name: "reallyme-ssi",
    repository: "https://github.com/reallyme/ssi.git",
    revision: git("rev-parse", "HEAD"),
    revision_state: "local_candidate",
    crate_name: "reallyme-ssi-proto",
    crate_version: "0.9.0",
    crate_checksum: null,
    files: [{ path, sha256: sha256(contents) }],
  };
  const writeLock = () => writeFileSync(join(root, "crates/proto/proto-source-lock.json"), JSON.stringify({
    schema_version: 1,
    sources: [source],
  }));
  writeLock();
  const check = (...args) => spawnSync(process.execPath, [join(scripts, "check_schema_source_lock.mjs"),
    ...args], { cwd: root, encoding: "utf8" });
  return { check, directory, source, upstreamProto, walletProto, writeLock };
}

test("local schema validation compares the pinned commit and release validation rejects local provenance", (t) => {
  const fixture = candidateFixture(t);
  writeFileSync(fixture.upstreamProto, "// Uncommitted checkout changes do not change the pin.\n");
  const candidate = fixture.check("--candidate-sources", fixture.directory);
  assert.equal(candidate.status, 0, candidate.stderr);
  assert.match(candidate.stdout, /\(candidate\)/u);
  const release = fixture.check();
  assert.equal(release.status, 1);
  assert.match(release.stderr, /requires registry provenance for release validation/u);
});

test("an updated file digest cannot substitute for the Git source", (t) => {
  const fixture = candidateFixture(t);
  const changed = 'syntax = "proto3";\nmessage Changed {}\n';
  writeFileSync(fixture.walletProto, changed);
  fixture.source.files[0].sha256 = sha256(changed);
  fixture.writeLock();
  const check = fixture.check("--candidate-sources", fixture.directory);
  assert.equal(check.status, 1);
  assert.match(check.stderr, /differs from the pinned Git candidate/u);
});

test("candidate source requires the exact revision and cannot carry a registry checksum", (t) => {
  const fixture = candidateFixture(t);
  fixture.source.revision = "f".repeat(40);
  fixture.writeLock();
  const missingRevision = fixture.check("--candidate-sources", fixture.directory);
  assert.equal(missingRevision.status, 1);
  assert.match(missingRevision.stderr, /Git revision is unavailable/u);

  fixture.source.crate_checksum = "a".repeat(64);
  fixture.writeLock();
  const registryClaim = fixture.check("--candidate-sources", fixture.directory);
  assert.equal(registryClaim.status, 1);
  assert.match(registryClaim.stderr, /invalid provenance for its revision state/u);
});
