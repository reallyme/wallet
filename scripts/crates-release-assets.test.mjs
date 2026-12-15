// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

const workflow = readFileSync(new URL("../.github/workflows/crates-release.yml", import.meta.url), "utf8");
const policy = JSON.parse(readFileSync(
  new URL("../conformance/features/wallet-package-policy-v1.json", import.meta.url), "utf8",
));
const names = [
  "crates-preflight.json",
  "crates-publication-ledger.json",
  ...policy.authorized_public_packages.map((name) => `${name}-${policy.release_version}.crate`),
];
const releaseTag = `reallyme-wallet-v${policy.release_version}`;

test("an approval for an outdated main commit cannot create a release tag", () => {
  const step = workflow.split("      - name: Create or verify immutable release tag\n")[1];
  assert.ok(step);
  const run = step.split("        run: |\n")[1]?.split("\n      - name:")[0];
  assert.ok(run);
  const root = mkdtempSync(join(tmpdir(), "wallet-release-tag-"));
  try {
    writeFileSync(join(root, "gh"), [
      "#!/bin/bash",
      'printf "%s\\n" "$*" >> calls.log',
      'if [[ "$1 $2" != "api repos/example/wallet/git/ref/heads/main" ]]; then exit 1; fi',
      `printf '%s\\n' '${"b".repeat(40)}'`,
      "",
    ].join("\n"), { mode: 0o700 });
    const result = spawnSync("bash", ["-c", run.replace(/^ {10}/gmu, "")], {
      cwd: root,
      encoding: "utf8",
      timeout: 15_000,
      env: {
        ...process.env,
        PATH: `${root}:${process.env.PATH}`,
        GITHUB_REPOSITORY: "example/wallet",
        GITHUB_OUTPUT: join(root, "release-tag-output"),
        GH_TOKEN: "",
        RELEASE_SHA: "a".repeat(40),
        RELEASE_VERSION: policy.release_version,
      },
    });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Current main no longer matches the approved release commit/u);
    assert.equal(readFileSync(join(root, "calls.log"), "utf8"),
      "api repos/example/wallet/git/ref/heads/main --jq .object.sha\n");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

const fixtureBytes = (name) => Buffer.from(`release asset fixture: ${name}\n`);
const asset = (name) => {
  const bytes = fixtureBytes(name);
  return {
    name,
    size: bytes.length,
    digest: `sha256:${createHash("sha256").update(bytes).digest("hex")}`,
    state: "uploaded",
  };
};

const mock = `#!/usr/bin/env node
const { appendFileSync, readFileSync, writeFileSync } = require("node:fs");
const { createHash } = require("node:crypto");
const { basename } = require("node:path");
const args = process.argv.slice(2);
const assetsPath = "remote-assets.json";
const assets = JSON.parse(readFileSync(assetsPath, "utf8"));
if (args[0] === "release" && args[1] === "view") {
  process.stdout.write(JSON.stringify({
    databaseId: 123,
    tagName: process.env.RELEASE_TAG,
    isDraft: process.env.MOCK_DRAFT === "true",
  }));
} else if (args[0] === "api" && args[1] === "--paginate" && args[2] === "--slurp" &&
    args[3] === "repos/example/wallet/releases/123/assets?per_page=100") {
  // Exercise multiple pages even though the fixture has fewer than 100 assets.
  process.stdout.write(JSON.stringify([assets.slice(0, 2), assets.slice(2)]));
} else if (args[0] === "release" && args[1] === "upload") {
  const path = args.at(-1);
  const bytes = readFileSync(path);
  const digest = process.env.MOCK_UPLOAD_DIGEST === "invalid"
    ? "sha256:" + "0".repeat(64)
    : "sha256:" + createHash("sha256").update(bytes).digest("hex");
  assets.push({name: basename(path), size: bytes.length, digest, state: "uploaded"});
  writeFileSync(assetsPath, JSON.stringify(assets));
  appendFileSync("mutations.log", "upload " + basename(path) + "\\n");
} else if (args[0] === "release" && args[1] === "edit" && args.includes("--draft=false")) {
  appendFileSync("mutations.log", "publish\\n");
} else {
  process.exitCode = 2;
}
`;

function finalize({ remote, isDraft = true, invalidUploadDigest = false }) {
  const step = workflow.split("      - name: Publish prepared GitHub release\n")[1];
  assert.ok(step);
  const run = step.split("        run: |\n")[1];
  assert.ok(run);
  const script = run.split("\n").map((line) => line.replace(/^ {10}/u, "")).join("\n");

  const root = mkdtempSync(join(tmpdir(), "wallet-release-assets-"));
  try {
    mkdirSync(join(root, "release-evidence"));
    for (const name of names) {
      writeFileSync(join(root, "release-evidence", name), fixtureBytes(name));
    }
    writeFileSync(join(root, "remote-assets.json"), JSON.stringify(remote));
    writeFileSync(join(root, "mutations.log"), "");
    writeFileSync(join(root, "gh"), mock, { mode: 0o700 });
    const result = spawnSync("bash", ["-c", script], {
      cwd: root,
      encoding: "utf8",
      timeout: 15_000,
      env: {
        ...process.env,
        PATH: `${root}:${dirname(process.execPath)}:${process.env.PATH}`,
        GH_TOKEN: "",
        GITHUB_REPOSITORY: "example/wallet",
        RELEASE_TAG: releaseTag,
        RELEASE_VERSION: policy.release_version,
        MOCK_DRAFT: String(isDraft),
        MOCK_UPLOAD_DIGEST: invalidUploadDigest ? "invalid" : "valid",
      },
    });
    assert.equal(result.error, undefined);
    return {
      ...result,
      mutations: readFileSync(join(root, "mutations.log"), "utf8").trim().split("\n").filter(Boolean),
    };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("resumes a draft with one reviewed asset and verifies the complete upload", () => {
  const result = finalize({ remote: [asset(names[0])] });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.mutations.length, names.length);
  assert.ok(!result.mutations.includes(`upload ${names[0]}`));
  assert.equal(result.mutations.at(-1), "publish");
});

test("an existing public release with all reviewed assets needs no mutation", () => {
  const result = finalize({ remote: names.map(asset), isDraft: false });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.mutations, []);
});

for (const [name, transform] of [
  ["same name and size with a different digest", (value) => ({ ...value, digest: "sha256:" + "0".repeat(64) })],
  ["different size", (value) => ({ ...value, size: value.size + 1 })],
  ["missing digest", (value) => ({ ...value, digest: null })],
  ["incomplete upload", (value) => ({ ...value, state: "new" })],
  ["unexpected name", (value) => ({ ...value, name: "unreviewed.json" })],
]) {
  test(`refuses an existing draft asset with ${name}`, () => {
    const result = finalize({ remote: [transform(asset(names[0]))] });
    assert.notEqual(result.status, 0);
    assert.deepEqual(result.mutations, []);
  });
}

test("verifies reported uploaded bytes before making the release public", () => {
  const result = finalize({ remote: [], invalidUploadDigest: true });
  assert.notEqual(result.status, 0);
  assert.equal(result.mutations.length, names.length);
  assert.ok(result.mutations.every((entry) => entry.startsWith("upload ")));
});

test("refuses a correctly named public asset with different bytes", () => {
  const remote = names.map(asset);
  remote[0].digest = "sha256:" + "0".repeat(64);
  const result = finalize({ remote, isDraft: false });
  assert.notEqual(result.status, 0);
  assert.deepEqual(result.mutations, []);
});
