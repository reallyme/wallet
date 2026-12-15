// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { setTimeout } from "node:timers/promises";

const MAX_ATTEMPTS = 4;
const REQUEST_TIMEOUT_MS = 30_000;
const INITIAL_RETRY_DELAY_MS = 1_000;
const MAX_RETRY_DELAY_MS = 30_000;
const MILLISECONDS_PER_SECOND = 1_000;

function retryDelay(header, attempt, now) {
  const fallback = INITIAL_RETRY_DELAY_MS * 2 ** attempt;
  if (header === null) return fallback;
  const value = header.trim();
  let requested;
  if (/^\d+$/u.test(value)) {
    const seconds = Number(value);
    if (!Number.isSafeInteger(seconds)) return null;
    requested = seconds * MILLISECONDS_PER_SECOND;
  } else {
    const deadline = Date.parse(value);
    if (!Number.isFinite(deadline) || new Date(deadline).toUTCString() !== value) return fallback;
    requested = Math.max(0, deadline - now);
  }
  // A longer server cooldown must fail this run rather than retry prematurely
  // or leave the release qualification waiting without a bounded deadline.
  if (requested > MAX_RETRY_DELAY_MS) return null;
  return Math.max(fallback, requested);
}

/** Retry only rate-limited reads; callers still validate every response byte. */
export async function fetchRegistryResponse(url, userAgent, {
  fetch: fetchResponse = globalThis.fetch,
  wait = setTimeout,
  now = Date.now,
} = {}) {
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
    let response;
    try {
      response = await fetchResponse(url, {
        headers: { "user-agent": userAgent },
        redirect: "follow",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      return { success: false, reason: "transport-failed" };
    }
    if (response.status !== 429 || attempt === MAX_ATTEMPTS - 1) {
      return { success: true, response };
    }
    const delay = retryDelay(response.headers.get("retry-after"), attempt, now());
    if (delay === null) return { success: true, response };
    try {
      // Discard the rejected response before another connection is requested.
      if (response.body !== null) await response.body.cancel();
      await wait(delay);
    } catch {
      return { success: false, reason: "retry-failed" };
    }
  }
  return { success: false, reason: "retry-limit" };
}
