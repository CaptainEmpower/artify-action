// Build provenance to be signed through public Sigstore (`sign-provenance-files`):
// which file is which version, and the SLSA statement about them. The digests
// come from the job's own files. sign.js then requires the registry to serve
// those bytes, so nothing is claimed about a file this job does not have.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');

const PREDICATE_TYPE = 'https://slsa.dev/provenance/v1';

// What `cargo package` and `npm pack` (and pnpm's) call the file of a version.
const ARCHIVE = {
  cargo: ({ name, version }) => `${name}-${version}.crate`,
  npm: ({ name, version }) => `${name.replace(/^@/, '').replace('/', '-')}-${version}.tgz`,
};

const isFile = (file) => fs.statSync(file, { throwIfNoEntry: false })?.isFile() ?? false;

// The statement names the commit GitHub says the run is about. A job that has
// checked out another one would sign a false statement, for good: refuse.
function assertCheckout(dir, commit, work) {
  const head = checkedOut(dir, work);
  if (head !== commit) {
    throw new Error(`the checkout is at ${head}, but this run is about ${commit}, which is what the signature would say. ` +
      'Run the workflow on the commit to publish; a package in a git submodule cannot be signed for this way');
  }
}

// The commit that is checked out in `dir`.
// In a container job the checkout belongs to another user, and git then reads it
// only if the user's own configuration trusts it: hence a HOME for this one call.
function checkedOut(dir, work) {
  const home = fs.mkdtempSync(path.join(work, 'git-'));
  fs.writeFileSync(path.join(home, '.gitconfig'), '[safe]\n\tdirectory = *\n');
  const { GIT_CONFIG_GLOBAL, ...env } = process.env;
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, env: { ...env, HOME: home }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch (err) {
    throw new Error(`cannot tell which commit is checked out: ${String(err.stderr || err.message).trim()}`);
  }
}

// The files `input` names, a file or directory per line. `digests` gives those
// of a subject's published file, or throws. `faults` says which lines are of no
// use, once every subject has been asked for. `cargo publish` leaves the files in
// `tmp-crate` under target/package, and `cargo package` in target/package itself.
function archives(input, workspace, ecosystem) {
  const entries = input.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const places = entries.map((entry) => path.resolve(workspace, entry));
  const used = new Set();
  const digests = (subject) => {
    const wanted = ARCHIVE[ecosystem](subject);
    const files = places.flatMap((place) => (isFile(place)
      ? [place].filter((file) => path.basename(file) === wanted)
      : [path.join(place, wanted), path.join(place, 'tmp-crate', wanted)].filter(isFile)));
    if (files.length === 0) throw new Error(`sign-provenance-files holds no ${wanted}`);
    const found = files.map((file) => {
      used.add(file);
      const bytes = fs.readFileSync(file);
      return { sha256: createHash('sha256').update(bytes).digest('hex'), sha512: createHash('sha512').update(bytes).digest('hex') };
    });
    if (found.some((digest) => digest.sha256 !== found[0].sha256)) throw new Error(`sign-provenance-files holds different files called ${wanted}`);
    return found[0];
  };
  const faults = () => entries.flatMap((entry, i) => {
    if (!fs.existsSync(places[i])) return [`sign-provenance-files ${entry} does not exist`];
    return isFile(places[i]) && !used.has(places[i]) ? [`sign-provenance-files ${entry} is the file of no package of this step`] : [];
  });
  return { digests, faults };
}

// What actions/attest-build-provenance says, from the same source: the claims of
// the job's OIDC token, which the job cannot choose.
function predicateFrom(claims, server = 'https://github.com') {
  const repository = `${server}/${claims.repository}`;
  const [workflow] = claims.workflow_ref.slice(claims.repository.length + 1).split('@');
  return {
    buildDefinition: {
      buildType: 'https://actions.github.io/buildtypes/workflow/v1',
      externalParameters: { workflow: { ref: claims.ref, repository, path: workflow } },
      internalParameters: {
        github: {
          event_name: claims.event_name,
          repository_id: claims.repository_id,
          repository_owner_id: claims.repository_owner_id,
          runner_environment: claims.runner_environment,
        },
      },
      resolvedDependencies: [{ uri: `git+${repository}@${claims.ref}`, digest: { gitCommit: claims.sha } }],
    },
    runDetails: {
      builder: { id: `${server}/${claims.job_workflow_ref}` },
      metadata: { invocationId: `${repository}/actions/runs/${claims.run_id}/attempts/${claims.run_attempt}` },
    },
  };
}

module.exports = { archives, assertCheckout, checkedOut, predicateFrom, PREDICATE_TYPE };
