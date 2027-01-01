// Signs OpenVEX documents (`sign-vex: true`) and build provenance
// (`sign-provenance-files`), between planning and attaching: through sigchain
// for a private repository, which publishes nothing, and through public Sigstore
// for a public one. Two steps, so that cosign is not handed the token:
//
//   prepare  has the token, runs no program. Looks up what each document is
//            about and writes one in-toto statement per document, and one for
//            the provenance of all packages.
//   sign     has the job's OIDC identity and not the token. Runs cosign, for
//            public Sigstore only.
//
// That is not a sandbox: cosign runs as the same user, as the generators do.
//
// A public signature is there for good, so it is made last and as seldom as possible:
// not before every version the document names is known to take it from this
// token, once however many versions those are, and not again for a version that
// already has it: a VEX document verified or not, provenance only if verified.
//
// Both rewrite the plan file. attach.js sends no document that still says
// `sign`, so one that could not be signed is reported, never sent unsigned.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { execFileSync } = require('node:child_process');
const { request } = require('./request.js');
const { fetchTool: pinnedTool } = require('./tools.js');
const { cleanEnv } = require('./sbom.js');
const provenance = require('./provenance.js');
const sigchain = require('./sigchain.js');
const { storeUrl, serverMessage, secureUrl, HINTS, NO_TOKEN } = require('./attach.js');

const STATEMENT = 'https://in-toto.io/Statement/v1';
// What the types of the two kinds of document start with.
const OPENVEX = 'https://openvex.dev/ns';
const SLSA = 'https://slsa.dev/provenance/';
const NO_IDENTITY = "the job needs 'permissions: id-token: write'";
const PAYLOAD = 'application/vnd.in-toto+json';
const MAX_PER_VERSION = 100; // the store's own limit

// The log cosign writes to. Artify checks bundles against log keys it has
// pinned; cosign's own default can move to a newer log whose key it lacks.
const SIGNING_CONFIG = path.join(__dirname, 'signing-config.json');

async function get(url, authorization, what, io) {
  const { status, body } = await request(url, { headers: { authorization }, redirect: 'manual' }, `artify-attest: ${what}`, io);
  if (status !== 200) {
    const hint = status === 403 ? 'The token needs packages:read as well, to sign' : status === 401 ? HINTS[401] : undefined;
    throw new Error([`${what} answered ${status}: ${serverMessage(body)}`, hint].filter(Boolean).join('. '));
  }
  return body;
}

// ------------------------------------------------------ what the registry serves

// Where cargo's index keeps a crate, by the length of its name. Artify finds the
// crate by the last segment, in the spelling it was published under.
function indexPath(crate) {
  const name = crate.toLowerCase();
  if (name.length < 3) return `${name.length}/${crate}`;
  return name.length === 3 ? `3/${name[0]}/${crate}` : `${name.slice(0, 2)}/${name.slice(2, 4)}/${crate}`;
}

const REGISTRIES = {
  // The digest is the one the store files the version under: for npm its SHA-512.
  async npm({ base, token, name, version }, io) {
    const body = await get(`${base}/${name.replace('/', '%2F')}`, `Bearer ${token}`, `the registry's entry for ${name}`, io);
    const [, hash] = /^sha512-([A-Za-z0-9+/]{86}==)$/.exec(JSON.parse(body.toString('utf8')).versions?.[version]?.dist?.integrity) ?? [];
    return hash && { sha512: Buffer.from(hash, 'base64').toString('hex') };
  },
  // Cargo's index takes the bare token. It still lists a yanked version, but
  // the store attaches nothing to one.
  async cargo({ base, token, name, version }, io) {
    const body = await get(`${base}/${indexPath(name)}`, token, `the registry's entry for ${name}`, io);
    const entry = body.toString('utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)).find((e) => e.vers === version);
    if (entry?.yanked) throw new Error(`${name}@${version} is yanked, so nothing can be attached to it`);
    return /^[0-9a-f]{64}$/.test(entry?.cksum) && { sha256: entry.cksum };
  },
};

function registryUrl(url, { tenant, ecosystem }) {
  return secureUrl(url || `https://${ecosystem}.artify.monster/t/${tenant}`, 'registry-url');
}

// ------------------------------------------------------------------- the store

function predicateOf(bundle) {
  try {
    const { payload, payloadType } = JSON.parse(bundle.toString('utf8')).dsseEnvelope;
    return payloadType === PAYLOAD ? JSON.parse(Buffer.from(payload, 'base64').toString('utf8')).predicate : undefined;
  } catch {
    return undefined;
  }
}

// Whether the version already has this document, about the bytes it has now and
// signed by a workflow of `signer`, the repository this job signs as. Without a
// `predicate`, any verified document of `type` will do: each run's provenance
// differs, and who signed an unverified one is only what its uploader says. Throws
// when it has no room for another beside the `others` this run attaches to it,
// or when another would fare no better.
async function alreadySigned({ url, token, signer, type, predicate, digest, others }, io) {
  const own = `https://github.com/${signer}/`.toLowerCase();
  const { attestations } = JSON.parse((await get(url, `Bearer ${token}`, 'the store\'s list', io)).toString('utf8'));
  let unverified;
  for (const row of attestations) {
    const verified = row.verification === 'verified';
    const identity = verified ? row.verifiedIdentity : row.claimedIdentity;
    if (!row.indexed || !row.predicateType?.startsWith(type) || !identity?.toLowerCase().startsWith(own)) continue;
    if (!Object.values(digest).includes(row.subjectDigest) || !(verified || predicate)) continue;
    if (predicate) {
      const stored = await get(`${url}/${encodeURIComponent(row.attestationDigest)}`, `Bearer ${token}`, 'a stored document', io);
      if (!isDeepStrictEqual(predicateOf(stored), predicate)) continue;
    }
    if (verified) return true;
    unverified = row;
  }
  if (unverified) {
    throw new Error(`Artify already has it, signed, and could not verify the signature (${unverified.verificationReason || unverified.verification}). ` +
      'Another would likely fare no better; to sign again all the same, raise the document\'s version');
  }
  const stored = attestations.filter((row) => row.uploaderType === 'user');
  if (stored.length + others.length < MAX_PER_VERSION) return false;
  // Bytes the store has already take no second place. A document to be signed is
  // new to it, whatever unsigned copy it has: it gets the bundle.
  const digests = new Set(stored.map((row) => row.attestationDigest));
  const added = others.filter((d) => d.sign || !digests.has(createHash('sha256').update(fs.readFileSync(d.file)).digest('hex'))).length;
  if (stored.length + added >= MAX_PER_VERSION) {
    throw new Error(`the version already has ${stored.length} attestations${added ? `, and this run adds ${added} more` : ''}; the store takes no more than ${MAX_PER_VERSION}`);
  }
  return false;
}

// Whether the store would take an attachment to this version from this token. It
// checks both before it reads the document, and refuses an empty one with a 400.
async function assertAttachable({ url, token }, io) {
  const { status, body } = await request(url, {
    method: 'PUT', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: '', redirect: 'manual',
  }, 'artify-attest: check that the document can be attached', io);
  if (status !== 400) throw new Error([`the store would not take it: it answered ${status}: ${serverMessage(body)}`, HINTS[status]].filter(Boolean).join('. '));
}

// --------------------------------------------------------------------- prepare

const purl = (ecosystem, { name, version }) => `pkg:${ecosystem}/${name.replace('@', '%40')}@${version.replaceAll('+', '%2B')}`;

// Each file to sign, with every place in the plan it is to be sent to.
function toSign(plan) {
  const files = new Map();
  for (const subject of plan.subjects) {
    for (const document of subject.documents.filter((d) => d.sign)) {
      files.set(document.file, [...(files.get(document.file) ?? []), { subject, document }]);
    }
  }
  return files;
}

// One version's part of a statement, or null when the version has the document,
// signed. `built`: the digests of the job's own file, for provenance.
async function statementSubject(subject, { type, predicate, built }, { tenant, ecosystem, token, base, from, signer }, io) {
  const { name, version } = subject;
  const digest = await REGISTRIES[ecosystem]({ base: from, token, name, version }, io);
  if (!digest) throw new Error(`the registry lists no digest for ${name}@${version}. ` +
    'Check that it is published, under this exact spelling, and not held by a publish rule');
  if (built && Object.entries(digest).some(([algorithm, hex]) => built[algorithm] !== hex)) {
    throw new Error('the registry serves other bytes than the file in sign-provenance-files. Name the exact file that was published');
  }
  const url = storeUrl(base, { tenant, ecosystem, name, version });
  // An SBOM, a provenance bundle, and the documents already prepared.
  const others = subject.documents.filter((d) => !d.held && (!d.sign || d.statement));
  if (await alreadySigned({ url, token, signer, type, predicate, digest, others }, io)) return null;
  await assertAttachable({ url, token }, io);
  // Verifiers look a file up by its SHA-256; npm's registry gives only a SHA-512.
  return { name: purl(ecosystem, subject), digest: built ? { ...digest, sha256: built.sha256 } : digest };
}

async function prepare(plan, { work, tenant, ecosystem, token, base, registry, signer, claims }, io) {
  const target = { tenant, ecosystem, token, base, signer, from: registryUrl(registry, { tenant, ecosystem }) };
  for (const [i, [file, uses]] of [...toSign(plan)].entries()) {
    const { kind, built } = uses[0].document;
    const statement = path.join(work, `statement-${i}.json`);
    const write = (subject, predicateType, predicate) => {
      if (subject.length > 0) fs.writeFileSync(statement, JSON.stringify({ _type: STATEMENT, subject, predicateType, predicate }));
    };
    const settle = ({ document }, part) => Object.assign(document, part ? { statement } : { sign: undefined, held: true });
    try {
      if (built) {
        if (!claims) throw new Error(NO_IDENTITY);
        const predicate = provenance.predicateFrom(claims, process.env.GITHUB_SERVER_URL);
        const parts = [];
        // Each package stands by itself: one that cannot be signed for is left out.
        for (const use of uses) {
          const { subject, document } = use;
          try {
            const part = await statementSubject(subject, { type: SLSA, built: document.built }, target, io);
            settle(use, part);
            if (part) parts.push(part);
          } catch (err) {
            subject.documents = subject.documents.filter((d) => d !== document);
            plan.problems.push(`${kind} of ${subject.name}@${subject.version} not signed, so not attached: ${err.message}`);
          }
        }
        write(parts, provenance.PREDICATE_TYPE, predicate);
      } else {
        // One document says the same about all its versions: signed for all of them, or for none.
        const predicate = JSON.parse(fs.readFileSync(file, 'utf8'));
        const parts = [];
        for (const { subject } of uses) parts.push(await statementSubject(subject, { type: OPENVEX, predicate }, target, io));
        write(parts.filter(Boolean), predicate['@context'], predicate);
        uses.forEach((use, n) => settle(use, parts[n]));
      }
    } catch (err) {
      drop(plan, file, `${kind} not signed, so not attached: ${err.message}`);
    }
  }
}

function drop(plan, file, problem) {
  for (const subject of plan.subjects) subject.documents = subject.documents.filter((d) => !(d.sign && d.file === file));
  plan.problems.push(problem);
}

// ------------------------------------------------------------------------ sign

// What cosign sees: what any generator sees, and the job's OIDC identity.
function cosignEnv(home, env = process.env) {
  const out = cleanEnv(home, env);
  for (const name of ['ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN']) if (env[name]) out[name] = env[name];
  return out;
}

// Through sigchain. It is never replaced by the public instance when it fails.
async function signPrivately(plan, { env, idToken }, io) {
  for (const [file, uses] of toSign(plan)) {
    const { kind, statement } = uses[0].document;
    try {
      if (!env.ACTIONS_ID_TOKEN_REQUEST_URL) throw new Error(NO_IDENTITY);
      const bundle = `${statement}.sigstore`;
      fs.writeFileSync(bundle, JSON.stringify(await sigchain.signStatement(fs.readFileSync(statement), plan.instance.authorities, idToken, io)));
      for (const { document } of uses) Object.assign(document, { sign: undefined, signed: true, file: bundle });
    } catch (err) {
      drop(plan, file, `${kind} not signed, so not attached: ${err.message}`);
    }
  }
}

async function sign(plan, { work, env = process.env, fetchTool = pinnedTool, idToken }, io) {
  const files = [...toSign(plan)];
  if (files.length === 0) return;
  // The plan names the instance. Without a name nothing may become public.
  if (plan.instance?.name === 'sigchain') {
    await signPrivately(plan, { env, idToken }, io);
    return;
  }
  if (plan.instance?.name !== 'public') throw new Error('the plan does not say which Sigstore instance signs');
  const home = fs.mkdtempSync(path.join(work, 'cosign-'));
  let cosign;
  let broken;
  try {
    if (!env.ACTIONS_ID_TOKEN_REQUEST_URL) throw new Error(NO_IDENTITY);
    cosign = await fetchTool('cosign', home, cleanEnv(home, env), io);
  } catch (err) {
    broken = err;
  }
  for (const [file, uses] of files) {
    const { kind, statement } = uses[0].document;
    try {
      if (broken) throw broken;
      const bundle = `${statement}.sigstore`;
      try {
        execFileSync(cosign, ['attest-blob', '--yes', '--statement', statement, '--bundle', bundle, '--signing-config', SIGNING_CONFIG], {
          cwd: home, env: cosignEnv(home, env), stdio: ['ignore', 'ignore', 'pipe'], timeout: 5 * 60_000,
        });
      } catch (err) {
        throw new Error(`cosign failed: ${String(err.stderr || err.message).trim().slice(-1500)}`);
      }
      if (!fs.existsSync(bundle)) throw new Error('cosign wrote no bundle');
      for (const { document } of uses) Object.assign(document, { sign: undefined, signed: true, file: bundle });
    } catch (err) {
      drop(plan, file, `${kind} not signed, so not attached: ${err.message}`);
    }
  }
}

// ---------------------------------------------- the github-script entry points

async function rewritePlan(core, fn) {
  const file = process.env.ATTEST_PLAN;
  try {
    const plan = JSON.parse(fs.readFileSync(file, 'utf8'));
    await fn(plan, path.dirname(file), { log: (line) => core.warning(line) });
    fs.writeFileSync(file, JSON.stringify(plan));
  } catch (err) {
    core.setFailed(`artify-attest: ${err.message}`);
  }
}

// What GitHub says about this job in its OIDC token. Undefined without `id-token: write`.
async function jobClaims(core, env = process.env) {
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL) return undefined;
  const [, claims] = (await core.getIDToken('sigstore')).split('.');
  return JSON.parse(Buffer.from(claims, 'base64url').toString('utf8'));
}

// The repository Sigstore will name as the signer: the one that holds the
// workflow file, which for a reusable workflow is not the one that runs it.
// Without an OIDC identity nothing can be signed, so nothing depends on it.
function signerRepository(claims, env = process.env) {
  if (!claims) return env.GITHUB_REPOSITORY;
  const { job_workflow_ref: ref } = claims;
  const [, repository] = /^([^/]+\/[^/]+)\//.exec(ref) ?? [];
  if (!repository) throw new Error(`the job's OIDC token names no workflow (job_workflow_ref is '${ref}')`);
  return repository;
}

// GitHub's own word on the repository, in the token it signed, before anything
// about it is made public.
function assertPublic(instance, claims) {
  if (instance?.name !== 'public' || instance.asked || !claims || claims.repository_visibility === 'public') return;
  throw new Error(`public Sigstore would publish this repository's name, and GitHub says it is ${claims.repository_visibility ?? 'of unknown visibility'}`);
}

async function runPrepare({ core }) {
  const e = process.env;
  const token = e.ATTEST_TOKEN || e.ARTIFY_TOKEN;
  if (!token) {
    core.setFailed(NO_TOKEN);
    return;
  }
  core.setSecret(token);
  await rewritePlan(core, async (plan, work, io) => {
    let claims;
    let signer;
    try {
      claims = await jobClaims(core);
      signer = signerRepository(claims);
      assertPublic(plan.instance, claims);
    } catch (err) {
      // Not a mistake in the inputs: report it as on-failure says, and let the rest be attached.
      for (const [file, [{ document }]] of toSign(plan)) drop(plan, file, `${document.kind} not signed, so not attached: ${err.message}`);
      return;
    }
    await prepare(plan, {
      work, token, tenant: e.ATTEST_TENANT, ecosystem: e.ATTEST_ECOSYSTEM, base: e.ATTEST_URL,
      registry: e.ATTEST_REGISTRY_URL, signer, claims,
    }, io);
  });
}

async function runSign({ core }) {
  await rewritePlan(core, (plan, work, io) => sign(plan, { work, idToken: (audience) => core.getIDToken(audience) }, io));
}

module.exports = { registryUrl, prepare, sign, runPrepare, runSign, assertPublic, indexPath, jobClaims, signerRepository, SIGNING_CONFIG };
