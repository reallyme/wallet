// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

test("repository privacy rejects forced additions, retained history, and unsafe archives", () => {
  const result = spawnSync("python3", [
    "-B", "-m", "unittest", "discover", "-s", "scripts", "-p", "test_repository_privacy*.py",
  ], { cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8", timeout: 300_000 });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
});
