// Tests exchange.js against a scripted registry: no network, no real sleeping.
// Run: node exchange.test.js (just test runs it too).
'use strict';

const assert = require('node:assert/strict');
const { exchange, run, MAX_ATTEMPTS, MAX_DELAY_MS, DEFAULT_DELAY_MS } = require('./exchange.js');

// A registry that answers each request with the next scripted response.
function registry(responses) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    const r = responses[Math.min(calls.length, responses.length) - 1];
    const headers = new Map(Object.entries(r.headers || {}));
    return {
      ok: r.status >= 200 && r.status < 300,
      status: r.status,
      headers: { get: (k) => headers.get(k.toLowerCase()) ?? null },
      text: async () => (typeof r.body === 'string' ? r.body : JSON.stringify(r.body)),
    };
  };
  return { fetch, calls };
}

const OK = { status: 200, body: { token: 'opaque-token', scopes: ['packages:read'], expires_at: 'later' } };
const LIMITED = (retryAfter, headers) => ({
  status: 429, headers,
  body: { success: false, error: { code: 'RATE_LIMIT_EXCEEDED', retryAfter } },
});

async function attempt(responses, { random = () => 0 } = {}) {
  const reg = registry(responses);
  const slept = [];
  const args = {
    url: 'https://cargo.example/-/oidc/token', jwt: 'jwt', body: '{"scopes":["packages:read"]}',
    fetch: reg.fetch, sleep: async (ms) => { slept.push(ms); }, random,
  };
  try {
    return { data: await exchange(args), calls: reg.calls, slept };
  } catch (err) {
    return { error: err.message, calls: reg.calls, slept };
  }
}

const cases = {
  async 'a token on the first answer is returned without waiting'() {
    const r = await attempt([OK]);
    assert.equal(r.data.token, 'opaque-token');
    assert.equal(r.calls.length, 1);
    assert.deepEqual(r.slept, []);
    assert.equal(r.calls[0].init.headers.authorization, 'Bearer jwt');
    assert.equal(r.calls[0].init.body, '{"scopes":["packages:read"]}');
  },

  async 'a 429 is waited out for the retryAfter the body names, plus jitter'() {
    const r = await attempt([LIMITED(46), OK], { random: () => 0.5 });
    assert.equal(r.data.token, 'opaque-token');
    assert.equal(r.calls.length, 2);
    // Jitter is up to a quarter of the delay: 46s -> up to 11.5s, half of it here.
    assert.deepEqual(r.slept, [46_000 + 5_750]);
  },

  async 'a short delay still gets at least 5s of jitter'() {
    const r = await attempt([LIMITED(2), OK], { random: () => 0.5 });
    assert.deepEqual(r.slept, [2_000 + 2_500]);
  },

  async 'the documented limits are the ones in force'() {
    assert.equal(MAX_ATTEMPTS, 4);
    assert.equal(MAX_DELAY_MS, 60_000);
    assert.equal(DEFAULT_DELAY_MS, 10_000);
  },

  async 'the wait finishes before the next request goes out'() {
    const order = [];
    const reg = registry([LIMITED(1), OK]);
    await exchange({
      url: 'u', jwt: 'j',
      fetch: async (...a) => { order.push('fetch'); return reg.fetch(...a); },
      sleep: async () => { await new Promise((r) => setImmediate(r)); order.push('slept'); },
      random: () => 0,
    });
    assert.deepEqual(order, ['fetch', 'slept', 'fetch']);
  },

  async 'each wait is logged with its status and length'() {
    const lines = [];
    const reg = registry([LIMITED(3), OK]);
    await exchange({ url: 'u', jwt: 'j', fetch: reg.fetch, sleep: async () => {}, random: () => 0, log: (l) => lines.push(l) });
    assert.deepEqual(lines, ['artify-setup: token exchange answered 429; retrying in 3s (attempt 2 of 4)']);
  },

  async 'a fractional Retry-After is honoured and a negative one is not'() {
    let r = await attempt([LIMITED(undefined, { 'retry-after': '1.5' }), OK]);
    assert.deepEqual(r.slept, [1_500]);
    r = await attempt([LIMITED(undefined, { 'retry-after': '-3' }), OK]);
    assert.deepEqual(r.slept, [DEFAULT_DELAY_MS]);
  },

  async 'a request that got no answer is retried, and the cause is named when it never does'() {
    const cause = Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' });
    const offline = async () => { throw Object.assign(new TypeError('fetch failed'), { cause }); };
    let slept = [];
    let calls = 0;
    const flaky = async (...a) => { calls += 1; if (calls === 1) return offline(); return registry([OK]).fetch(...a); };
    const data = await exchange({ url: 'u', jwt: 'j', fetch: flaky, sleep: async (ms) => slept.push(ms), random: () => 0 });
    assert.equal(data.token, 'opaque-token');
    assert.deepEqual(slept, [DEFAULT_DELAY_MS]);

    slept = [];
    await assert.rejects(
      exchange({ url: 'u', jwt: 'j', fetch: offline, sleep: async (ms) => slept.push(ms), random: () => 0 }),
      /got no answer after 4 attempt\(s\) \(fetch failed: ENOTFOUND\)/);
    assert.equal(slept.length, MAX_ATTEMPTS - 1);
  },

  async 'the Retry-After header wins over the body'() {
    const r = await attempt([LIMITED(46, { 'retry-after': '3' }), OK]);
    assert.deepEqual(r.slept, [3_000]);
  },

  async 'a delay past the cap is capped'() {
    const r = await attempt([LIMITED(99_999), OK]);
    assert.deepEqual(r.slept, [MAX_DELAY_MS]);
  },

  async 'a Retry-After that is not seconds falls back to the default delay'() {
    const r = await attempt([LIMITED(undefined, { 'retry-after': 'Wed, 21 Oct 2026 07:28:00 GMT' }), OK]);
    assert.deepEqual(r.slept, [10_000]);
  },

  async 'an unavailable edge (502, 503, 504) is retried with the default delay'() {
    for (const status of [502, 503, 504]) {
      const r = await attempt([{ status, body: 'upstream unavailable' }, OK]);
      assert.equal(r.data.token, 'opaque-token', String(status));
      assert.deepEqual(r.slept, [10_000], String(status));
    }
  },

  async 'a rate limit that never lifts fails after the last attempt, naming the limit'() {
    const r = await attempt([LIMITED(1)]);
    assert.equal(r.calls.length, MAX_ATTEMPTS);
    assert.equal(r.slept.length, MAX_ATTEMPTS - 1);
    assert.match(r.error, /still rate-limited \(429\) after 4 attempt\(s\)/);
    assert.doesNotMatch(r.error, /trust binding/);
  },

  async 'a 401 fails at once and blames the trust binding'() {
    const r = await attempt([{ status: 401, body: 'no binding' }, OK]);
    assert.equal(r.calls.length, 1);
    assert.deepEqual(r.slept, []);
    assert.match(r.error, /token exchange failed \(401\): no binding\. This job needs a trust binding/);
  },

  async 'a 403 and a 400 fail at once too'() {
    for (const status of [400, 403, 404, 422]) {
      const r = await attempt([{ status, body: 'no' }, OK]);
      assert.equal(r.calls.length, 1, String(status));
      assert.match(r.error, new RegExp(`failed \\(${status}\\)`));
    }
  },

  async 'a 200 that is not JSON, or has no token, fails without a retry'() {
    let r = await attempt([{ status: 200, body: '<html>' }, OK]);
    assert.equal(r.error, 'artify-setup: exchange response was not JSON');
    assert.equal(r.calls.length, 1);
    r = await attempt([{ status: 200, body: { scopes: [] } }, OK]);
    assert.equal(r.error, 'artify-setup: exchange response missing token');
    assert.equal(r.calls.length, 1);
  },

  async 'run() masks the token before it outputs it, and fails the step on an error'() {
    const realFetch = globalThis.fetch;
    const env = { ...process.env };
    const log = [];
    const core = {
      setSecret: (v) => log.push(['secret', v]), setOutput: (k, v) => log.push(['output', k, v]),
      setFailed: (m) => log.push(['failed', m]), info: () => {}, warning: () => {},
    };
    try {
      process.env.REGISTRY_URL = 'https://cargo.example/';
      delete process.env.EXCHANGE_URL;
      globalThis.fetch = registry([OK]).fetch;
      await run({ core });
      assert.deepEqual(log, [['secret', 'opaque-token'], ['output', 'token', 'opaque-token']]);

      log.length = 0;
      const reg = registry([{ status: 401, body: 'no binding' }]);
      globalThis.fetch = reg.fetch;
      await run({ core });
      assert.equal(reg.calls[0].url, 'https://cargo.example/-/oidc/token');
      assert.equal(log.length, 1);
      assert.equal(log[0][0], 'failed');
    } finally {
      globalThis.fetch = realFetch;
      process.env = env;
    }
  },
};

(async () => {
  let failed = 0;
  for (const [name, fn] of Object.entries(cases)) {
    try { await fn(); console.log(`ok   ${name}`); } catch (err) { failed += 1; console.log(`FAIL ${name}\n     ${err.message}`); }
  }
  console.log(failed ? `exchange: ${failed} failure(s)` : `exchange: all ${Object.keys(cases).length} case(s) passed`);
  process.exit(failed ? 1 : 0);
})();
