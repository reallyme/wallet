// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";

const ARCHIVE_NAME = /^[a-z0-9][a-z0-9_-]*-\d+\.\d+\.\d+\.crate$/u;
const CACHE_DOMAIN = "reallyme.wallet.packaged-build.v1";

export class PackagedBuildCacheError extends Error {
  /** @param {"invalid-archive-set" | "archive-unavailable"} code */
  constructor(code) {
    super(code);
    this.name = "PackagedBuildCacheError";
    this.code = code;
  }
}

/** Keep extracted builds separate from the workspace and earlier archive sets. */
export function packagedBuildEnvironment(packageDirectory, archiveNames, environment = process.env) {
  if (!Array.isArray(archiveNames) || archiveNames.length === 0
      || archiveNames.some((name) => typeof name !== "string" || !ARCHIVE_NAME.test(name))
      || new Set(archiveNames).size !== archiveNames.length) {
    throw new PackagedBuildCacheError("invalid-archive-set");
  }
  const inputs = [];
  for (const name of archiveNames) {
    let bytes;
    try {
      bytes = readFileSync(path.join(packageDirectory, name));
    } catch {
      throw new PackagedBuildCacheError("archive-unavailable");
    }
    inputs.push([name, createHash("sha256").update(bytes).digest("hex")]);
  }
  // Extracted paths can retain their timestamps across reviews. Binding the
  // complete ordered archive set prevents those paths from reusing old code.
  const digest = createHash("sha256").update(CACHE_DOMAIN).update(JSON.stringify(inputs)).digest("hex");
  return {
    ...environment,
    CARGO_TARGET_DIR: path.resolve(packageDirectory, "verified-archive-targets", digest),
  };
}
