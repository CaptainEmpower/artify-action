// SBOMs made elsewhere, for versions already published (`sbom-files`): no
// checkout says what was published, so each document's own metadata.component
// says which version it is about. Everything is read before anything is used, so
// one bad document means none is attached.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { productOf } = require('./vex.js');
const { versionOf } = require('./pypi.js');

const SUFFIX = '.cdx.json';
const MAX_BYTES = 25 * 1024 * 1024; // the store's own limit
const VERSIONS = new Set(['1.5', '1.6']);

// The files of one line of the input. A link in a directory is refused: the
// directory may be an artifact of another job.
function filesOf(entry, workspace) {
  const full = path.resolve(workspace, entry);
  if (!fs.existsSync(full)) throw new Error(`sbom-files ${entry} does not exist`);
  if (!fs.statSync(full).isDirectory()) return [full];
  const found = fs.readdirSync(full, { withFileTypes: true }).filter((e) => e.name.endsWith(SUFFIX));
  if (found.length === 0) throw new Error(`sbom-files ${entry} holds no *${SUFFIX} file`);
  return found.map((e) => {
    if (!e.isFile()) throw new Error(`${path.join(entry, e.name)} is not a regular file`);
    return path.join(full, e.name);
  }).sort();
}

// Returns { name, version, file }; throws when the document may not be attached.
function readSbom(file, label, ecosystem) {
  const { size } = fs.statSync(file);
  if (size > MAX_BYTES) throw new Error(`${label} has ${size} bytes; the store takes no more than ${MAX_BYTES}`);
  let bom;
  try {
    bom = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    throw new Error(`${label} is not a JSON document (${err.message})`);
  }
  if (bom?.bomFormat !== 'CycloneDX' || !VERSIONS.has(bom.specVersion)) throw new Error(`${label} is not a CycloneDX 1.5 or 1.6 document`);
  if (!Array.isArray(bom.components)) throw new Error(`${label} has no components list`);
  const { group, name, version, purl } = bom.metadata?.component ?? {};
  const full = group ? `${group}/${name}` : name;
  const subject = ecosystem === 'pypi' ? versionOf(full, version) : productOf(`pkg:${ecosystem}/${full}@${version}`);
  if (!subject) throw new Error(`${label}: its metadata.component does not name a published ${ecosystem} version (got '${full}@${version}')`);
  if (purl != null && !String(purl).startsWith(`pkg:${ecosystem}/`)) throw new Error(`${label} is about ${purl}, which is no ${ecosystem} package`);
  return { name: subject.name, version: subject.version, file };
}

function readSboms(input, workspace, ecosystem) {
  const files = new Set(input.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).flatMap((entry) => filesOf(entry, workspace)));
  const seen = new Map();
  return [...files].map((file) => {
    const label = path.relative(workspace, file);
    const sbom = readSbom(file, label, ecosystem);
    const key = `${sbom.name}@${sbom.version}`;
    if (seen.has(key)) throw new Error(`${seen.get(key)} and ${label} are both about ${key}`);
    seen.set(key, label);
    return sbom;
  });
}

module.exports = { readSboms };
