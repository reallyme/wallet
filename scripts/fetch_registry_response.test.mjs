// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";

import { fetchRegistryResponse } from "./fetch_registry_response.mjs";

const FIXTURE_URL = "https://registry.invalid/fixture";
const USER_AGENT = "reallyme-wallet-test/1.0";

function fixture(statuses, retryAfter = null) {
  const delays = [];
  const responses = [];
  const calls = [];
  const dependencies = {
    fetch: async (url, options) => {
      calls.push({ url, options });
      const response = new Response("fixture", {
        status: statuses[Math.min(calls.length - 1, statuses.length - 1)],
        headers: retryAfter === null ? {} : { "retry-after": retryAfter },
      });
      responses.push(response);
      return response;
    },
    wait: async (milliseconds) => { delays.push(milliseconds); },
    now: () => 0,
  };
  return { dependencies, calls, delays, responses };
}

test("a successful response reaches the unchanged bounded-byte verifier", async () => {
  const state = fixture([200]);
  const result = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, state.dependencies);
  assert.equal(result.success, true);
  assert.equal(await result.response.text(), "fixture");
  assert.deepEqual(state.delays, []);
  assert.equal(state.calls[0].options.headers["user-agent"], USER_AGENT);
  assert.equal(state.calls[0].options.signal instanceof AbortSignal, true);
});

test("rate limits discard old bodies and retry the exact read", async () => {
  const state = fixture([429, 429, 200]);
  const result = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, state.dependencies);
  assert.equal(result.success, true);
  assert.equal(result.response.status, 200);
  assert.deepEqual(state.delays, [1000, 2000]);
  assert.equal(state.responses[0].bodyUsed, true);
  assert.equal(state.responses[1].bodyUsed, true);
  assert.equal(state.calls.every((call) => call.url === FIXTURE_URL), true);
});

test("persistent rate limits stop after four attempts and remain failures", async () => {
  const state = fixture([429]);
  const result = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, state.dependencies);
  assert.equal(result.success, true);
  assert.equal(result.response.status, 429);
  assert.equal(result.response.ok, false);
  assert.equal(state.calls.length, 4);
  assert.deepEqual(state.delays, [1000, 2000, 4000]);
});

test("valid server cooldowns are honored in seconds and HTTP dates", async () => {
  for (const header of ["3", "Thu, 01 Jan 1970 00:00:03 GMT"]) {
    const state = fixture([429, 200], header);
    const result = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, state.dependencies);
    assert.equal(result.success, true);
    assert.equal(result.response.status, 200);
    assert.deepEqual(state.delays, [3000]);
  }
});

test("excessive cooldowns fail without waiting or retrying early", async () => {
  for (const header of ["31", "99999999999999999999999999999", "Thu, 01 Jan 1970 00:00:31 GMT"]) {
    const state = fixture([429, 200], header);
    const result = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, state.dependencies);
    assert.equal(result.success, true);
    assert.equal(result.response.ok, false);
    assert.equal(state.calls.length, 1);
    assert.deepEqual(state.delays, []);
  }
});

test("malformed or elapsed cooldowns use bounded backoff", async () => {
  for (const header of ["invalid", "-1", "Wed, 31 Feb 1970 00:00:03 GMT", "Wed, 31 Dec 1969 23:59:59 GMT", "0"]) {
    const state = fixture([429, 200], header);
    const result = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, state.dependencies);
    assert.equal(result.success, true);
    assert.equal(result.response.status, 200);
    assert.deepEqual(state.delays, [1000]);
  }
});

test("other HTTP errors and transport failures are never hidden by retry", async () => {
  for (const status of [401, 403, 404, 500]) {
    const state = fixture([status]);
    const result = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, state.dependencies);
    assert.equal(result.success, true);
    assert.equal(result.response.status, status);
    assert.equal(state.calls.length, 1);
    assert.deepEqual(state.delays, []);
  }
  const result = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, {
    fetch: async () => Promise.reject(),
  });
  assert.deepEqual(result, { success: false, reason: "transport-failed" });
});

test("a failed response cancellation or retry wait fails closed", async () => {
  const cancellation = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, {
    fetch: async () => ({ status: 429, headers: new Headers(), body: { cancel: async () => Promise.reject() } }),
  });
  assert.deepEqual(cancellation, { success: false, reason: "retry-failed" });
  const state = fixture([429, 200]);
  const result = await fetchRegistryResponse(FIXTURE_URL, USER_AGENT, {
    ...state.dependencies,
    wait: async () => Promise.reject(),
  });
  assert.deepEqual(result, { success: false, reason: "retry-failed" });
});
