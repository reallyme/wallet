// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { packagedBuildEnvironment, PackagedBuildCacheError } from "./packaged_build_cache.mjs";

function fixture(t) {
  const directory = mkdtempSync(path.join(tmpdir(), "wallet-package-cache-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const names = ["reallyme-wallet-types-0.3.1.crate", "reallyme-wallet-storage-0.3.1.crate"];
  names.forEach((name, index) => writeFileSync(path.join(directory, name), Buffer.from([index, 1])));
  return { directory, names };
}

test("one reviewed archive set shares a cache isolated from the workspace target", (t) => {
  const { directory, names } = fixture(t);
  const original = { CARGO_TARGET_DIR: "/workspace/target", RUSTFLAGS: "-Dwarnings" };
  const first = packagedBuildEnvironment(directory, names, original);
  const second = packagedBuildEnvironment(directory, names, original);
  assert.equal(first.CARGO_TARGET_DIR, second.CARGO_TARGET_DIR);
  assert.equal(path.dirname(first.CARGO_TARGET_DIR), path.join(directory, "verified-archive-targets"));
  assert.notEqual(first.CARGO_TARGET_DIR, original.CARGO_TARGET_DIR);
  assert.equal(first.RUSTFLAGS, original.RUSTFLAGS);
  assert.deepEqual(original, { CARGO_TARGET_DIR: "/workspace/target", RUSTFLAGS: "-Dwarnings" });
});

test("changed bytes invalidate the cache even with identical names, size and timestamps", (t) => {
  const { directory, names } = fixture(t);
  const file = path.join(directory, names[0]);
  const fixed = new Date(0);
  utimesSync(file, fixed, fixed);
  const before = packagedBuildEnvironment(directory, names).CARGO_TARGET_DIR;
  writeFileSync(file, Buffer.from([2, 1]));
  utimesSync(file, fixed, fixed);
  assert.notEqual(packagedBuildEnvironment(directory, names).CARGO_TARGET_DIR, before);
});

test("archive membership and reviewed dependency order are part of cache identity", (t) => {
  const { directory, names } = fixture(t);
  const original = packagedBuildEnvironment(directory, names).CARGO_TARGET_DIR;
  assert.notEqual(packagedBuildEnvironment(directory, [...names].reverse()).CARGO_TARGET_DIR, original);
  assert.notEqual(packagedBuildEnvironment(directory, names.slice(0, 1)).CARGO_TARGET_DIR, original);
});

test("ambiguous archive sets and paths outside the reviewed directory fail closed", (t) => {
  const { directory, names } = fixture(t);
  for (const invalid of [[], [names[0], names[0]], ["../outside.crate"], ["/absolute.crate"], [null]]) {
    assert.throws(() => packagedBuildEnvironment(directory, invalid),
      (error) => error instanceof PackagedBuildCacheError && error.code === "invalid-archive-set");
  }
  assert.throws(() => packagedBuildEnvironment(directory, ["missing-0.3.1.crate"]),
    (error) => error instanceof PackagedBuildCacheError && error.code === "archive-unavailable");
});
