// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const directories = [
  "vectors/protojson",
  "crates/proto/tests/fixtures/protojson",
  "crates/proto-codec/tests/fixtures/proto/protojson",
  "crates/proto-codec/tests/fixtures/fuzz",
  "fuzz/corpus/wallet_proto_json",
];

function generateFixtures(descriptor) {
  function convert(operation, input) {
    const json = execFileSync("buf", [
      "convert", descriptor, "--type", `reallyme.wallet.v1.WalletOperation${operation}`,
      "--from", "-#format=txtpb", "--to", "-#format=json",
    ], { cwd: root, input, encoding: "utf8" });
    return JSON.parse(json);
  }

  function getCredential(id) {
    return convert("Request", `get_credential_record: { credential_id: ${JSON.stringify(id)} }`);
  }

  const get = getCredential("credential-golden-1");
  const remove = convert("Response", "result: { delete_credential_record: {} }");
  const withUnknownField = getCredential("credential-1");
  withUnknownField.getCredentialRecord.unrecognizedField = true;
  const withUnknownEnum = convert("Request", `
    apply_wallet_lifecycle_event: {
      wallet_instance_id: "wallet-unit-1"
      event: WALLET_LIFECYCLE_EVENT_SUSPEND
      now: { seconds: 11 }
    }
  `);
  withUnknownEnum.applyWalletLifecycleEvent.event = "WALLET_LIFECYCLE_EVENT_UNKNOWN_TO_THIS_SCHEMA";
  const wrongShape = { ...get, getCredentialRecord: [] };

  // A JSON object cannot retain duplicate keys. Join two encoded operation fields at the wire boundary.
  const repeatedOperation = ["one", "two"].map((id) => JSON.stringify(getCredential(id)).slice(1, -1));
  return new Map([
    ["get-credential-request.json", JSON.stringify(get)],
    ["delete-credential-success-response.json", JSON.stringify(remove)],
    ["malicious-unknown-field.json", JSON.stringify(withUnknownField)],
    ["malicious-unknown-enum.json", JSON.stringify(withUnknownEnum)],
    ["malicious-wrong-shape.json", JSON.stringify(wrongShape)],
    ["malicious-duplicate-operation.json", `{${repeatedOperation.join(",")}}`],
  ]);
}

function run(check) {
  const scratch = mkdtempSync(join(tmpdir(), "wallet-protojson-"));
  try {
    const descriptor = join(scratch, "wallet.binpb");
    execFileSync("buf", ["build", ".", "--exclude-source-info", "-o", descriptor], { cwd: root });
    const fixtures = generateFixtures(descriptor);
    for (const directory of directories) {
      for (const [filename, json] of fixtures) {
        const path = join(root, directory, filename);
        const expected = `${json}\n`;
        if (check) {
          if (readFileSync(path, "utf8") !== expected) {
            process.stderr.write(`ProtoJSON fixture differs: ${directory}/${filename}\n`);
            process.exitCode = 1;
          }
        } else {
          writeFileSync(path, expected);
        }
      }
    }
  } finally {
    rmSync(scratch, { force: true, recursive: true });
  }
}

const args = process.argv.slice(2);
if (args.length === 0 || (args.length === 1 && args[0] === "--check")) {
  run(args.length === 1);
} else {
  process.stderr.write("Usage: node scripts/regenerate_wallet_protojson_fixtures.mjs [--check]\n");
  process.exitCode = 2;
}
