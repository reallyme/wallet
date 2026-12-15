// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Policy checks must still inspect production items that follow inline tests.
// Literal/comment masking is only for locating item boundaries; callers receive
// the original production text so policy markers cannot hide in a raw string.

const MAX_RUST_SOURCE_CHARACTERS = 4 * 1024 * 1024;

export class RustSourceError extends Error {
  constructor() {
    super("invalid_rust_source");
    this.name = "RustSourceError";
    this.code = "invalid_rust_source";
  }
}

export function maskRustLiterals(source) {
  const characters = source.split("");
  const mask = (start, end) => {
    for (let index = start; index < end; index += 1) {
      if (characters[index] !== "\n" && characters[index] !== "\r") characters[index] = " ";
    }
  };
  let index = 0;
  while (index < source.length) {
    const start = index;
    if (source.startsWith("//", index)) {
      const next = source.indexOf("\n", index);
      index = next === -1 ? source.length : next;
    } else if (source.startsWith("/*", index)) {
      let depth = 1;
      index += 2;
      while (index < source.length && depth !== 0) {
        if (source.startsWith("/*", index)) { depth += 1; index += 2; }
        else if (source.startsWith("*/", index)) { depth -= 1; index += 2; }
        else index += 1;
      }
      if (depth !== 0) throw new RustSourceError();
    } else {
      const raw = /^(?:b|c)?r(#{0,255})"/u.exec(source.slice(index));
      if (raw !== null) {
        const terminator = `"${raw[1]}`;
        const end = source.indexOf(terminator, index + raw[0].length);
        if (end === -1) throw new RustSourceError();
        index = end + terminator.length;
      } else if (source[index] === '"') {
        index += 1;
        let closed = false;
        while (index < source.length) {
          if (source[index] === "\\") index += 2;
          else if (source[index] === '"') { index += 1; closed = true; break; }
          else index += 1;
        }
        if (!closed) throw new RustSourceError();
      } else {
        const character = /^'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|[^\n])|[^'\\\n])'/u.exec(source.slice(index));
        if (character === null) { index += 1; continue; }
        index += character[0].length;
      }
    }
    mask(start, index);
  }
  return characters.join("");
}

function closingDelimiter(source, start, open, close) {
  let depth = 0;
  for (let index = start; index < source.length; index += 1) {
    if (source[index] === open) depth += 1;
    else if (source[index] === close) {
      depth -= 1;
      if (depth === 0) return index + 1;
    }
  }
  throw new RustSourceError();
}

export function stripInlineRustTests(source) {
  if (typeof source !== "string" || source.length > MAX_RUST_SOURCE_CHARACTERS) throw new RustSourceError();
  const masked = maskRustLiterals(source);
  const output = source.split("");
  for (const attribute of masked.matchAll(/#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]/gu)) {
    let cursor = attribute.index + attribute[0].length;
    while (cursor < masked.length) {
      if (/\s/u.test(masked[cursor])) { cursor += 1; continue; }
      if (masked.startsWith("#[", cursor)) {
        cursor = closingDelimiter(masked, cursor + 1, "[", "]");
        continue;
      }
      break;
    }
    while (cursor < masked.length && masked[cursor] !== ";" && masked[cursor] !== "{") cursor += 1;
    if (cursor === masked.length) throw new RustSourceError();
    const end = masked[cursor] === ";" ? cursor + 1 : closingDelimiter(masked, cursor, "{", "}");
    for (let index = attribute.index; index < end; index += 1) {
      if (output[index] !== "\n" && output[index] !== "\r") output[index] = " ";
    }
  }
  return output.join("");
}
