// Build provenance to be signed through public Sigstore (`sign-provenance-files`):
// which file is which version, and the SLSA statement about them. The digests
// come from the job's own files. sign.js then requires the registry to serve
// those bytes, so nothing is claimed about a file this job does not have.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

const PREDICATE_TYPE = 'https://slsa.dev/provenance/v1';

// What `cargo package` and `npm pack` (and pnpm's) call the file of a version.
const ARCHIVE = {
  cargo: ({ name, version }) => `${name}-${version}.crate`,
  npm: ({ name, version }) => `${name.replace(/^@/, '').replace('/', '-')}-${version}.tgz`,
};

const isFile = (file) => fs.statSync(file, { throwIfNoEntry: false })?.isFile() ?? false;

// A function that gives the digests of a subject's published file, or throws.
// `input`: a file or directory per line. `cargo publish` leaves the files in
// `tmp-crate` under target/package, and `cargo package` in target/package itself.
function archives(input, workspace, ecosystem) {
  const entries = input.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const places = entries.map((entry) => {
    const full = path.resolve(workspace, entry);
    if (!fs.existsSync(full)) throw new Error(`sign-provenance-files ${entry} does not exist`);
    return full;
  });
  return (subject) => {
    const wanted = ARCHIVE[ecosystem](subject);
    const files = places.flatMap((place) => (isFile(place)
      ? [place].filter((file) => path.basename(file) === wanted)
      : [path.join(place, wanted), path.join(place, 'tmp-crate', wanted)].filter(isFile)));
    if (files.length === 0) throw new Error(`sign-provenance-files holds no ${wanted}`);
    const found = files.map((file) => {
      const bytes = fs.readFileSync(file);
      return { sha256: createHash('sha256').update(bytes).digest('hex'), sha512: createHash('sha512').update(bytes).digest('hex') };
    });
    if (found.some((digest) => digest.sha256 !== found[0].sha256)) throw new Error(`sign-provenance-files holds different files called ${wanted}`);
    return found[0];
  };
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

module.exports = { archives, predicateFrom, PREDICATE_TYPE };
