// Second half of the attest action: send each document sbom.js planned to
// Artify's attestation store, and report what happened. The only place the
// token is used. No generator runs here.
'use strict';

const fs = require('node:fs');
const { request } = require('./request.js');

const DEFAULT_URL = 'https://attestations.artify.monster';

function storeUrl(base, { tenant, ecosystem, name, version }) {
  const origin = new URL(base || DEFAULT_URL);
  const local = ['127.0.0.1', 'localhost'].includes(origin.hostname);
  if (origin.protocol !== 'https:' && !(origin.protocol === 'http:' && local)) {
    throw new Error(`attestations-url must start with https:// (got '${base}')`);
  }
  // Encoded once, as one segment: `@acme/ui` is `%40acme%2Fui`.
  const segments = ['t', tenant, 'attestations', ecosystem, name, version].map(encodeURIComponent);
  return `${origin.toString().replace(/\/+$/, '')}/${segments.join('/')}`;
}

function serverMessage(body) {
  const text = body.toString('utf8');
  try {
    const { error, message } = JSON.parse(text);
    const code = typeof error === 'string' ? error : error?.code;
    return [code, message ?? error?.message].filter(Boolean).join(': ') || text.slice(0, 500);
  } catch {
    return text.slice(0, 500);
  }
}

const HINTS = {
  401: 'The token is not valid here or has expired; ask for a longer one with ttl-seconds.',
  403: 'The token needs packages:write for this package and tenant.',
  404: 'The registry has no such version for this tenant, or it is yanked. Put this step after the publish step.',
  422: 'A signed document must name the published bytes: attest the exact file that was published.',
};

// Whether a 200 or 201 is the store's own answer for a stored, indexed
// attestation, and not, say, a proxy's page. An unindexed SBOM is not scanned.
function isIndexed(body) {
  try {
    return JSON.parse(body.toString('utf8'))?.indexed === true;
  } catch {
    return false;
  }
}

async function attach({ url, token, body }, io) {
  const { status, body: answer, attempts } = await request(url, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body,
    // Never carry the token to wherever a redirect points.
    redirect: 'manual',
  }, 'artify-attest: attach', io);
  if (status === 200 || status === 201) {
    if (!isIndexed(answer)) {
      throw new Error(`the store answered ${status} but did not confirm the document is indexed: ${serverMessage(answer)}`);
    }
    return status === 201 ? 'attached' : 'already attached';
  }
  const tries = attempts > 1 ? ` after ${attempts} attempts` : '';
  throw new Error([`the store answered ${status}${tries}: ${serverMessage(answer)}`, HINTS[status]].filter(Boolean).join('. '));
}

// Attach every planned document, however many fail. Returns { done, problems }.
async function attachAll({ subjects, problems }, { base, tenant, ecosystem, token }, io) {
  const done = [];
  const failed = [...problems];
  for (const { name, version, documents } of subjects) {
    const url = storeUrl(base, { tenant, ecosystem, name, version });
    for (const { kind, file } of documents) {
      try {
        const outcome = await attach({ url, token, body: fs.readFileSync(file) }, io);
        done.push(`${kind} of ${name}@${version} ${outcome}`);
      } catch (err) {
        failed.push(`${kind} of ${name}@${version} not attached: ${err.message}`);
      }
    }
  }
  return { done, problems: failed };
}

// The github-script entry point.
async function run({ core }) {
  const e = process.env;
  const token = e.ATTEST_TOKEN || e.ARTIFY_TOKEN;
  core.setOutput('attached', 'false');
  if (!token) {
    core.setFailed('artify-attest: no token. Pass the token output of the artify-action step as `token`, ' +
      'or let that step export ARTIFY_TOKEN (export: true).');
    return;
  }
  core.setSecret(token);
  let result;
  try {
    result = await attachAll(JSON.parse(fs.readFileSync(e.ATTEST_PLAN, 'utf8')), {
      base: e.ATTEST_URL, tenant: e.ATTEST_TENANT, ecosystem: e.ATTEST_ECOSYSTEM, token,
    }, { log: (line) => core.warning(line) });
  } catch (err) {
    core.setFailed(`artify-attest: ${err.message}`);
    return;
  }
  for (const line of result.done) core.notice(`artify-attest: ${line}`);
  if (result.problems.length === 0) {
    core.setOutput('attached', 'true');
    return;
  }
  const report = e.ATTEST_ON_FAILURE === 'fail' ? core.error : core.warning;
  for (const line of result.problems) report(`artify-attest: ${line}`);
  const summary = 'artify-attest: the package is published, but not all of its evidence is attached. ' +
    'Attaching again later is safe; publishing again is not needed.';
  if (e.ATTEST_ON_FAILURE === 'fail') core.setFailed(summary);
  else core.warning(summary);
}

module.exports = { run, attachAll, storeUrl };
