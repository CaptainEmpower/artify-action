// Trade the job's OIDC JWT for a short-lived opaque registry token.
//
// Called from action.yml's exchange step through actions/github-script, and
// from exchange.test.js with a fake fetch, clock and jitter source.
//
// A rate limit is the one failure worth waiting out. Artify's auth endpoint
// answers HTTP 429 RATE_LIMIT_EXCEEDED, tenant-wide, when several jobs exchange
// at once (measured 2026-12-21: three of ten publish jobs started together
// failed with `retryAfter: 46`, and each passed on a manual re-run). So a 429,
// and a 502/503/504 from the edge in front of it, is retried, after the delay
// the server names (the Retry-After header, else the body's `retryAfter`) plus
// a jitter of up to a quarter of that delay (at least JITTER_MS), so jobs
// refused together do not return together. A request that got no answer at
// all (DNS, a reset connection) is retried like a 503. Every other
// status fails at once: a 401/403 is a missing or narrower trust binding, and
// waiting cannot grant one. Re-sending the exchange is safe because it only
// mints a fresh token from the same JWT.
'use strict';

const RETRYABLE = new Set([429, 502, 503, 504]);
const MAX_ATTEMPTS = 4;
const DEFAULT_DELAY_MS = 10_000;
const MAX_DELAY_MS = 60_000;
const JITTER_MS = 5_000;
const JITTER_SHARE = 0.25;

// The delay a refused response asks for, in milliseconds, capped so a hostile
// or mistaken value cannot hold a runner. Retry-After may also be an HTTP
// date; anything that is not a non-negative number of seconds falls back to
// the default.
function delayFor(res, text) {
  const seconds = (v) => (/^\d+(\.\d+)?$/.test(String(v).trim()) ? Number(v) : NaN);
  let s = seconds(res.headers?.get?.('retry-after') ?? '');
  if (Number.isNaN(s)) {
    try { s = seconds(JSON.parse(text)?.error?.retryAfter ?? ''); } catch { s = NaN; }
  }
  const ms = Number.isNaN(s) ? DEFAULT_DELAY_MS : s * 1000;
  return Math.min(ms, MAX_DELAY_MS);
}

function failure(status, text, attempts) {
  if (status === 429) {
    return `artify-setup: token exchange still rate-limited (429) after ${attempts} attempt(s): ${text}. ` +
      'Artify limits OIDC exchanges per tenant; run fewer exchanging jobs at once or re-run this one.';
  }
  if (RETRYABLE.has(status)) {
    return `artify-setup: token exchange failed (${status}) after ${attempts} attempt(s): ${text}. ` +
      'The registry was unavailable; re-run the job.';
  }
  return `artify-setup: token exchange failed (${status}): ${text}. This job needs a trust binding ` +
    `granting the requested scopes to ${process.env.GITHUB_REPOSITORY} for ${process.env.GITHUB_REF}.`;
}

// Returns the parsed response ({ token, scopes, expires_at, ... }); throws an
// Error whose message is the line to fail the step with.
async function exchange({ url, jwt, body, fetch, sleep, random = Math.random, log = () => {} }) {
  for (let attempt = 1; ; attempt += 1) {
    let res;
    try {
      res = await fetch(url, {
        method: 'POST',
        headers: { authorization: `Bearer ${jwt}`, 'content-type': 'application/json' },
        body: body || '{}',
      });
    } catch (err) {
      // No answer at all: the same transient class as a 503, but with nothing
      // to read a delay from. Keep the cause's code, which `fetch failed` hides.
      const why = [err.message, err.cause?.code || err.cause?.message].filter(Boolean).join(': ');
      if (attempt >= MAX_ATTEMPTS) {
        throw new Error(`artify-setup: token exchange got no answer after ${attempt} attempt(s) (${why}). Re-run the job.`);
      }
      await wait(DEFAULT_DELAY_MS, `got no answer (${why})`, attempt, { sleep, random, log });
      continue;
    }
    const text = await res.text();
    if (res.ok) {
      let data;
      try { data = JSON.parse(text); } catch { throw new Error('artify-setup: exchange response was not JSON'); }
      if (!data || !data.token) throw new Error('artify-setup: exchange response missing token');
      return data;
    }
    if (!RETRYABLE.has(res.status) || attempt >= MAX_ATTEMPTS) {
      throw new Error(failure(res.status, text, attempt));
    }
    await wait(delayFor(res, text), `answered ${res.status}`, attempt, { sleep, random, log });
  }
}

// Shared with attest/attach.js, which names its own request in `label`.
async function wait(delay, what, attempt, { sleep, random, log, label = 'artify-setup: token exchange' }) {
  const ms = delay + Math.floor(random() * Math.max(JITTER_MS, delay * JITTER_SHARE));
  log(`${label} ${what}; retrying in ${Math.round(ms / 1000)}s ` +
    `(attempt ${attempt + 1} of ${MAX_ATTEMPTS})`);
  await sleep(ms);
}

// The github-script entry point.
async function run({ core }) {
  // Build the default via the URL API so a trailing slash on registry-url
  // can't produce a non-canonical `//-/oidc/token` path.
  const url = process.env.EXCHANGE_URL || new URL('/-/oidc/token', process.env.REGISTRY_URL).toString();
  let data;
  try {
    data = await exchange({
      url,
      jwt: process.env.OIDC_JWT,
      body: process.env.EXCHANGE_BODY,
      fetch: globalThis.fetch,
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
      log: (line) => core.warning(line),
    });
  } catch (err) {
    core.setFailed(err.message);
    return;
  }
  core.setSecret(data.token);
  core.setOutput('token', data.token);
  const scopes = Array.isArray(data.scopes) ? data.scopes.join(', ') : 'n/a';
  core.info(`artify-setup: exchanged OIDC token for an opaque token (scopes ${scopes}; expires ${data.expires_at || 'n/a'})`);
}

module.exports = { run, exchange, delayFor, wait, RETRYABLE, MAX_ATTEMPTS, MAX_DELAY_MS, DEFAULT_DELAY_MS, JITTER_MS };
