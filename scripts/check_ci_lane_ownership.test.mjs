// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const root = fileURLToPath(new URL("..", import.meta.url));
const checker = resolve(root, "scripts/check_ci_lane_ownership.mjs");

test("CI rejects evidence dependencies outside the reviewed manual caller", () => {
  const snapshot = mkdtempSync(resolve(tmpdir(), "wallet-ci-contract-"));
  try {
    mkdirSync(resolve(snapshot, ".github/workflows"), { recursive: true });
    mkdirSync(resolve(snapshot, "scripts"));
    const workflows = readdirSync(resolve(root, ".github/workflows"));
    for (const name of workflows) {
      writeFileSync(
        resolve(snapshot, ".github/workflows", name),
        readFileSync(resolve(root, ".github/workflows", name)),
      );
    }
    writeFileSync(
      resolve(snapshot, "scripts/check_security_gates.sh"),
      readFileSync(resolve(root, "scripts/check_security_gates.sh")),
    );
    const run = () => spawnSync(process.execPath, [checker], {
      cwd: snapshot,
      encoding: "utf8",
    });
    assert.equal(run().status, 0);
    const rustPath = resolve(snapshot, ".github/workflows/rust-ci.yml");
    const rustSource = readFileSync(rustPath, "utf8");
    const packageStart = rustSource.indexOf("  package-archives:");
    assert.ok(packageStart > 0);
    writeFileSync(rustPath, rustSource.slice(0, packageStart) +
      rustSource.slice(packageStart).replace("fetch-depth: 0", "fetch-depth: 1"));
    const shallow = run();
    assert.equal(shallow.status, 1);
    assert.match(shallow.stderr, /package inspection needs complete history/u);
    writeFileSync(rustPath, rustSource);
    for (const name of workflows) {
      const path = resolve(snapshot, ".github/workflows", name);
      const source = readFileSync(path, "utf8");
      for (const dependency of [
        "repository: reallyme/identity-conformance",
        "repository: REALLYME/IDENTITY-TAXONOMY",
        "run: node scripts/generate_wallet_taxonomy_evidence.mjs --check",
        "repository: reallyme/zk",
        "repository: reallyme/ssi",
      ]) {
        writeFileSync(path, `${source}\n${dependency}\n`);
        const result = run();
        assert.equal(result.status, 1);
        assert.match(result.stderr, /public CI must/u);
      }
      writeFileSync(path, source);
    }
  } finally {
    rmSync(snapshot, { recursive: true, force: true });
  }
});

test("registry provenance needs no ZK checkout and retained source pins must still match", () => {
  const snapshot = mkdtempSync(resolve(tmpdir(), "wallet-release-ci-contract-"));
  try {
    mkdirSync(resolve(snapshot, ".github/workflows"), { recursive: true });
    mkdirSync(resolve(snapshot, "scripts"));
    for (const path of [
      ".github/workflows/crates-package-preflight.yml",
      ".github/workflows/crates-release.yml",
      "scripts/sibling-source-provenance.json",
    ]) {
      writeFileSync(resolve(snapshot, path), readFileSync(resolve(root, path)));
    }
    const run = () => spawnSync(process.execPath, [
      resolve(root, "scripts/check_crates_release_workflows.mjs"),
    ], { cwd: snapshot, encoding: "utf8" });
    assert.equal(run().status, 0);
    const provenance = JSON.parse(readFileSync(
      resolve(snapshot, "scripts/sibling-source-provenance.json"), "utf8",
    ));
    const dependency = provenance.repositories.find((row) => row.directory === "openid4vp");
    assert.ok(dependency);
    for (const name of ["crates-package-preflight.yml", "crates-release.yml"]) {
      const path = resolve(snapshot, ".github/workflows", name);
      const source = readFileSync(path, "utf8");
      const checkout = /uses: (actions\/checkout@[0-9a-f]{40})/u.exec(source)?.[1];
      assert.ok(checkout);
      const step = [
        "      - name: Checkout reviewed protocol source",
        `        uses: ${checkout}`,
        "        with:",
        "          repository: reallyme/openid4vp",
        `          ref: ${dependency.commit}`,
        "          persist-credentials: false",
        "",
      ].join("\n");
      writeFileSync(path, `${source}\n${step}`);
      assert.equal(run().status, 0);
      writeFileSync(path, `${source}\n${step.replace(
        `ref: ${dependency.commit}`, `ref: ${"0".repeat(40)}`,
      )}`);
      const result = run();
      assert.equal(result.status, 1);
      assert.match(result.stderr, /source checkout does not pin openid4vp/u);
      writeFileSync(path, source);
    }
  } finally {
    rmSync(snapshot, { recursive: true, force: true });
  }
});

test("the reusable fuzz lane stages and executes all smoke targets", () => {
  const snapshot = mkdtempSync(resolve(tmpdir(), "wallet-fuzz-handoff-"));
  const targets = ["wallet_proto_decode", "wallet_proto_json", "wallet_identifier", "wallet_state_machine"];
  try {
    const workflow = readFileSync(resolve(root, ".github/workflows/fuzz-checks.yml"), "utf8");
    const staging = /      - name: Stage fuzz executables\n        run: \|\n((?:          [^\n]*\n)+)/u.exec(workflow)?.[1];
    const directory = /WALLET_FUZZ_BINARY_DIRECTORY: ([a-z-]+)/u.exec(workflow)?.[1];
    assert.ok(staging);
    assert.equal(directory, "fuzz-binaries");
    assert.ok(workflow.indexOf("name: Stage fuzz executables") < workflow.indexOf("name: Run bounded fuzz smoke corpus"));
    const tools = resolve(snapshot, "tools");
    const results = resolve(snapshot, "results");
    const compiled = resolve(snapshot, "fuzz/target/reviewed-test-host/release");
    for (const path of [tools, results, compiled]) mkdirSync(path, { recursive: true });
    writeFileSync(resolve(tools, "rustc"), "#!/bin/sh\nprintf 'host: reviewed-test-host\\n'\n", { mode: 0o755 });
    writeFileSync(resolve(tools, "cargo"), `#!/bin/sh
[ "$*" = '+nightly-2026-11-16 fuzz list' ] || exit 64
printf '%s\\n' ${targets.join(" ")}
`, { mode: 0o755 });
    for (const target of targets) {
      writeFileSync(resolve(compiled, target), `#!/bin/sh
printf '%s\\n' "$@" > "\${WALLET_TEST_RESULTS:?}/${target}.args"
`, { mode: 0o755 });
    }
    const env = { ...process.env, PATH: `${tools}:${process.env.PATH ?? ""}`,
      WALLET_TEST_RESULTS: results, WALLET_FUZZ_BINARY_DIRECTORY: directory,
      WALLET_FUZZ_RUNS: "16", WALLET_FUZZ_TARGET: "" };
    const staged = spawnSync("bash", ["-e", "-o", "pipefail", "-c", staging.replace(/^ {10}/gmu, "")], {
      cwd: snapshot, env, encoding: "utf8", timeout: 15_000,
    });
    assert.equal(staged.status, 0, staged.stderr);
    const run = (overrides = {}) => spawnSync("bash", [resolve(root, "scripts/run-fuzz-smoke.sh")], {
      cwd: snapshot, env: { ...env, ...overrides }, encoding: "utf8", timeout: 15_000,
    });
    const completed = run();
    assert.equal(completed.status, 0, completed.stderr);
    for (const target of targets) {
      assert.deepEqual(readFileSync(resolve(results, `${target}.args`), "utf8").trim().split("\n"), [
        "-runs=16", "-rss_limit_mb=4096", `-artifact_prefix=fuzz/artifacts/${target}/`, `fuzz/corpus/${target}`,
      ]);
    }
    assert.equal(run({ WALLET_FUZZ_BINARY_DIRECTORY: undefined }).status, 1);
    rmSync(resolve(snapshot, directory, targets[0]));
    assert.equal(run().status, 66);
  } finally {
    rmSync(snapshot, { recursive: true, force: true });
  }
});
