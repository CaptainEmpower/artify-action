// One HTTP request, retried as exchange.js retries: up to MAX_ATTEMPTS, after the
// delay the server names plus jitter. A 429, any 5xx and a request that got no
// answer are retried; every other answer is returned at once. That is more than
// the exchange retries (429 and 502-504), because both callers are safe to
// repeat: a tool download, and an attach, where re-sending an identical document
// changes nothing. A lost attach is easy to miss, as it only warns by default.
'use strict';

const { delayFor, wait, MAX_ATTEMPTS, DEFAULT_DELAY_MS } = require('../exchange.js');

// Per attempt, so a hung connection cannot hold a job whose package is out.
const TIMEOUT_MS = 120_000;

const retryable = (status) => status === 429 || status >= 500;

const defaults = {
  fetch: (...args) => globalThis.fetch(...args),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  random: Math.random,
  log: () => {},
};

// Returns { status, body: Buffer, attempts }; throws when no attempt got an answer.
async function request(url, init, label, io = {}) {
  const { fetch, ...waiting } = { ...defaults, ...io, label };
  for (let attempt = 1; ; attempt += 1) {
    let res;
    let body;
    try {
      res = await fetch(url, { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
      body = Buffer.from(await res.arrayBuffer());
    } catch (err) {
      const why = [err.message, err.cause?.code || err.cause?.message].filter(Boolean).join(': ');
      if (attempt >= MAX_ATTEMPTS) throw new Error(`no answer after ${attempt} attempt(s) (${why})`);
      await wait(DEFAULT_DELAY_MS, `got no answer (${why})`, attempt, waiting);
      continue;
    }
    if (!retryable(res.status) || attempt >= MAX_ATTEMPTS) return { status: res.status, body, attempts: attempt };
    await wait(delayFor(res, body.toString('utf8')), `answered ${res.status}`, attempt, waiting);
  }
}

module.exports = { request };
