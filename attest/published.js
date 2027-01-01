// `from-published-crate: true`: generate each SBOM from the crate the registry
// serves, not from this checkout. A .crate carries the Cargo.toml and Cargo.lock
// it was published with, so the SBOM is right whenever it is made: after a
// failed attach, from a later commit, or in a repository that commits no
// Cargo.lock, where the checkout would resolve to other versions.
//
// Two steps, so that no program is given the action's token: run() has it and
// only downloads; runGenerate() does not. There `cargo fetch` still has the
// cargo credentials of the job, which it needs for private dependencies, and
// the generator has none (see cargoSboms).
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { request } = require('./request.js');
const { NO_TOKEN, HINTS, serverMessage } = require('./attach.js');
const { indexPath, registryUrl } = require('./sign.js');

async function read(url, token, what, io, absent = []) {
  const { status, body } = await request(url, { headers: { authorization: token }, redirect: 'manual' }, `artify-attest: ${what}`, io);
  if (absent.includes(status)) return Buffer.alloc(0);
  if (status !== 200) throw new Error([`${what} answered ${status}: ${serverMessage(body)}`, status === 401 ? HINTS[401] : undefined].filter(Boolean).join('. '));
  return body;
}

// The published file, checked against the index, or { absent: why } when nothing
// can be attached to that version.
async function download({ base, token, name, version }, io) {
  const index = await read(`${base}/${indexPath(name)}`, token, `the registry's entry for ${name}`, io, [404]);
  const entry = index.toString('utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)).find((e) => e.vers === version);
  if (!entry) return { absent: 'is not in the registry' };
  if (entry.yanked) return { absent: 'is yanked' };
  const crate = await read(`${base}/dl/${encodeURIComponent(name)}/${encodeURIComponent(version)}/download`, token, 'its download', io);
  if (createHash('sha256').update(crate).digest('hex') !== entry.cksum) throw new Error('its download is not the file the registry lists');
  return { crate };
}

async function downloadAll(plan, { base, token, work }, { log = () => {}, ...io } = {}) {
  const kept = [];
  for (const [i, subject] of plan.subjects.entries()) {
    const { name, version } = subject;
    try {
      const { crate, absent } = await download({ base, token, name, version }, { log, ...io });
      // The workflow may hold a crate back on purpose, or have failed before it, so this is not a failure.
      if (absent) {
        log(`artify-attest: ${name}@${version} ${absent}; skipped`);
        continue;
      }
      const dir = path.join(work, `published-${i}`);
      fs.mkdirSync(dir);
      fs.writeFileSync(path.join(dir, 'crate'), crate);
      kept.push({ ...subject, published: dir });
    } catch (err) {
      plan.problems.push(`nothing attached to ${name}@${version}: ${err.message}`);
    }
  }
  plan.subjects = kept;
}

const planOf = (file) => ({ file, work: path.dirname(file), plan: JSON.parse(fs.readFileSync(file, 'utf8')) });

// The github-script entry points.
async function run({ core }) {
  const e = process.env;
  const token = e.ATTEST_TOKEN || e.ARTIFY_TOKEN;
  if (!token) {
    core.setFailed(NO_TOKEN);
    return;
  }
  core.setSecret(token);
  try {
    const { file, work, plan } = planOf(e.ATTEST_PLAN);
    const base = registryUrl(e.ATTEST_REGISTRY_URL, { tenant: e.ATTEST_TENANT, ecosystem: 'cargo' });
    await downloadAll(plan, { base, token, work }, { log: (line) => core.warning(line) });
    fs.writeFileSync(file, JSON.stringify(plan));
  } catch (err) {
    core.setFailed(`artify-attest: ${err.message}`);
  }
}

async function runGenerate({ core }) {
  const { generatePublished } = require('./sbom.js');
  try {
    const { file, work, plan } = planOf(process.env.ATTEST_PLAN);
    await generatePublished(plan, { work, log: (line) => core.info(line) });
    fs.writeFileSync(file, JSON.stringify(plan));
  } catch (err) {
    core.setFailed(`artify-attest: ${err.message}`);
  }
}

module.exports = { run, runGenerate, downloadAll };
