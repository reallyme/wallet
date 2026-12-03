// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { RustSourceError, stripInlineRustTests } from "./read_rust_production_source.mjs";

test("production after inline and external tests remains inspected", () => {
  const source = '#[cfg(test)] mod tests { fn t() { serde_json::json!({"x": 1}); } }\npub fn production() { serde_json::from_slice(b"{}"); }\n#[cfg(test)] #[path="test.rs"] mod tests2;\npub struct Boundary;';
  const production = stripInlineRustTests(source);
  assert.ok(!production.includes("fn t()"));
  assert.ok(!production.includes("tests2"));
  assert.ok(production.includes("serde_json::from_slice"));
  assert.ok(production.includes("pub struct Boundary"));
  assert.equal(production.length, source.length);
});

test("braces and fake attributes in literals and nested comments do not alter scope", () => {
  const source = 'const S: &str = r##"#[cfg(test)] } {"##;\n#[cfg(test)] mod tests { /* { /* } */ { */ fn t() { let c = \'}\'; let s = "}"; } }\npub fn production<\'a>() {}';
  const production = stripInlineRustTests(source);
  assert.ok(production.includes('r##"#[cfg(test)] } {"##'));
  assert.ok(!production.includes("fn t()"));
  assert.ok(production.includes("pub fn production"));
});

test("unterminated comments, strings, and test bodies fail closed", () => {
  for (const source of ['/* unfinished', 'const S: &str = "unfinished', '#[cfg(test)] mod tests {', 'const S: &str = r#"unfinished']) {
    assert.throws(() => stripInlineRustTests(source), RustSourceError);
  }
});
