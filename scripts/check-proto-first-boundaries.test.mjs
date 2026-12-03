// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const repository = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("boundary checks reject contract drift and keep inspecting code after tests", async (context) => {
  const root = mkdtempSync(join(tmpdir(), "wallet-contract-policy-"));
  try {
    const inventory = spawnSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
      cwd: repository, encoding: "utf8", timeout: 10_000,
    });
    assert.equal(inventory.status, 0);
    for (const path of new Set(inventory.stdout.split("\0").filter(Boolean))) {
      if (!existsSync(join(repository, path))) continue;
      mkdirSync(dirname(join(root, path)), { recursive: true });
      copyFileSync(join(repository, path), join(root, path));
    }
    const run = () => spawnSync(process.execPath, [join(root, "scripts/check-proto-first-boundaries.mjs")], {
      encoding: "utf8", timeout: 20_000,
    });
    const baseline = run();
    assert.equal(baseline.status, 0, baseline.stderr);

    const cases = [
      {
        name: "handwritten journal encoding",
        path: "crates/runtime/src/encode_operation_replay.rs",
        mutate: (text) => `${text}\nfn write_frame(record: &mut Vec<u8>) { record.extend_from_slice(b"frame"); }\n`,
        diagnostic: /contains forbidden boundary text.*extend_from_slice/u,
      },
      {
        name: "an error variant absent from protobuf",
        path: "crates/attestation/src/error.rs",
        mutate: (text) => text.replace("pub enum AttestationErrorReason {", "pub enum AttestationErrorReason {\n    UnmodeledFailure,"),
        diagnostic: /AttestationErrorReason::UnmodeledFailure is absent from protobuf/u,
      },
      {
        name: "a serialized contract after an inline test module",
        path: "crates/runtime/src/encode_operation_replay.rs",
        mutate: (text) => `${text}\n#[cfg(test)] mod fixture {}\n#[derive(serde::Serialize)]\nstruct UnmodeledContract { count: u64 }\n`,
        diagnostic: /handwritten serialized contract UnmodeledContract/u,
      },
      {
        name: "a writer in the read-only previous-record adapter",
        path: "crates/runtime/src/decode_previous_operation_replay.rs",
        mutate: (text) => `${text}\nfn write_frame(record: &mut Vec<u8>) { record.extend_from_slice(b"frame"); }\n`,
        diagnostic: /contains forbidden boundary text.*extend_from_slice/u,
      },
    ];
    for (const fixture of cases) {
      await context.test(fixture.name, () => {
        const path = join(root, fixture.path);
        const original = readFileSync(path, "utf8");
        try {
          const modified = fixture.mutate(original);
          assert.notEqual(modified, original);
          writeFileSync(path, modified);
          const result = run();
          assert.equal(result.error, undefined);
          assert.equal(result.status, 1, result.stderr);
          assert.match(result.stderr, fixture.diagnostic);
        } finally {
          writeFileSync(path, original);
        }
      });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
