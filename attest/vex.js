// OpenVEX documents: which files, whether each may be attached, and to which
// versions. A document is attached as a person wrote it. This never writes a
// statement, and never carries one over to a version the document does not name.
//
// The checks refuse what the store would accept but show wrongly or not at all.
// Above all a statement with no subcomponent: it covers everything the package
// contains, so it would excuse findings nobody has looked at.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const CONTEXT = 'https://openvex.dev/ns/v0.2.0';
const SUFFIX = '.openvex.json';
const JUSTIFICATIONS = new Set([
  'component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist',
]);
const STATUSES = new Set(['not_affected', 'affected', 'fixed', 'under_investigation']);

const VERSION = String.raw`\d+\.\d+\.\d+(?:(?:[-+]|%2[Bb])(?:[0-9A-Za-z.+-]|%2[Bb])+)?`;
// No qualifier and no subpath: the store would match neither to the version.
const PRODUCTS = {
  npm: new RegExp(String.raw`^pkg:npm/((?:(?:@|%40)[^\s/@?#%]+/)?[^\s/@?#%]+)@(${VERSION})$`),
  cargo: new RegExp(String.raw`^pkg:cargo/([A-Za-z][A-Za-z0-9_-]*)@(${VERSION})$`),
};
const COMPONENT = /^pkg:[a-z][a-z0-9.+-]*\/(?:@|%40)?[^\s@?#]+@[^\s@?#]+(?:\?[^\s#]+)?$/;

const text = (v) => typeof v === 'string' && v.trim() !== '';
const bare = (purl) => decodeURIComponent(purl.replace(/[?#].*$/, ''));
const isComponent = (purl) => {
  if (typeof purl !== 'string' || !COMPONENT.test(purl)) return false;
  try { return Boolean(bare(purl)); } catch { return false; } // a malformed escape
};
const list = (v) => Array.isArray(v) && v.length > 0;

function productOf(purl) {
  for (const [ecosystem, pattern] of Object.entries(PRODUCTS)) {
    const m = typeof purl === 'string' ? pattern.exec(purl) : null;
    if (m) return { ecosystem, name: decodeURIComponent(m[1]), version: decodeURIComponent(m[2]) };
  }
  return null;
}

// Why this statement may not be attached, or null.
function fault(s) {
  if (!text(s?.vulnerability?.name)) return 'has no vulnerability.name';
  if (!STATUSES.has(s.status)) return `has an unknown status '${s.status}'`;
  if (s.status === 'not_affected') {
    if (!JUSTIFICATIONS.has(s.justification)) return `is not_affected without a justification OpenVEX knows (got '${s.justification}')`;
    if (!text(s.impact_statement)) return 'is not_affected without an impact_statement that explains it';
  } else if (s.justification != null || s.impact_statement != null) {
    return `is ${s.status}, but still has the justification or impact_statement of not_affected`;
  }
  if (s.status === 'affected' && !text(s.action_statement)) return 'is affected without an action_statement';
  if (!list(s.products)) return 'names no product';
  for (const p of s.products) {
    if (!productOf(p?.['@id'])) return `has a product '@id' that is not pkg:npm/<name>@<version> or pkg:cargo/<name>@<version> (got '${p?.['@id']}')`;
    if (!list(p.subcomponents)) return `names no subcomponent of ${p['@id']}, so it would cover everything the package contains`;
    for (const c of p.subcomponents) {
      if (!isComponent(c?.['@id'])) return `has a subcomponent '@id' that is not a purl with a version (got '${c?.['@id']}')`;
    }
  }
  return null;
}

// Returns { file, label, claims: [{ product, vulnerability, status, components }] }; throws when refused.
function readDocument(file, label) {
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    throw new Error(`${label} is not a JSON document (${err.message})`);
  }
  if (doc?.['@context'] !== CONTEXT) throw new Error(`${label} is not OpenVEX 0.2.0: its @context must be ${CONTEXT}`);
  for (const name of ['@id', 'author', 'timestamp']) if (!text(doc[name])) throw new Error(`${label} has no ${name}`);
  if (!list(doc.statements)) throw new Error(`${label} has no statements`);
  const claims = doc.statements.flatMap((s, i) => {
    const why = fault(s);
    if (why) throw new Error(`${label}: statement ${i + 1} ${why}`);
    return s.products.map((p) => ({
      product: productOf(p['@id']), vulnerability: s.vulnerability.name, status: s.status,
      components: p.subcomponents.map((c) => c['@id']),
    }));
  });
  return { file, label, claims };
}

// `input` holds one file or directory per line. All are read before any is
// used, so one bad document means none is attached.
function readDocuments(input, workspace) {
  const files = input.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).flatMap((entry) => {
    const full = path.resolve(workspace, entry);
    if (!fs.existsSync(full)) throw new Error(`vex-files ${entry} does not exist`);
    if (!fs.statSync(full).isDirectory()) return [full];
    return fs.readdirSync(full).filter((f) => f.endsWith(SUFFIX)).sort().map((f) => path.join(full, f));
  });
  return [...new Set(files)].map((file) => readDocument(file, path.relative(workspace, file)));
}

// Cargo reads `_` as `-` and ignores case, and so does the store.
const sameName = (ecosystem) => (a, b) => {
  const key = (n) => (ecosystem === 'cargo' ? n.toLowerCase().replaceAll('_', '-') : n);
  return key(a) === key(b);
};
const planned = ({ file, label }) => ({ kind: `VEX ${label}`, file });

// Every version of `ecosystem` the documents name, each with the documents that name it.
function namedSubjects(documents, ecosystem) {
  const subjects = new Map();
  for (const document of documents) {
    for (const { product } of document.claims) {
      if (product.ecosystem !== ecosystem) continue;
      const key = `${product.name}@${product.version}`;
      const subject = subjects.get(key) ?? { name: product.name, version: product.version, documents: [] };
      if (!subject.documents.some((d) => d.file === document.file)) subject.documents.push(planned(document));
      subjects.set(key, subject);
    }
  }
  return [...subjects.values()];
}

// The documents that name this version.
function documentsFor(documents, ecosystem, { name, version }) {
  const same = sameName(ecosystem);
  return documents
    .filter(({ claims }) => claims.some(({ product: p }) => p.ecosystem === ecosystem && p.version === version && same(p.name, name)))
    .map(planned);
}

// "Not affected" claims about other versions of this package whose component
// this version still contains, and that no document makes about this version:
// someone has to look again. Returns ["<vulnerability> in <component>"].
function unreviewed(documents, ecosystem, { name, version }, bom) {
  const same = sameName(ecosystem);
  const contained = new Set((bom?.components ?? []).filter((c) => isComponent(c?.purl)).map((c) => bare(c.purl)));
  const [current, others] = [new Set(), new Set()];
  for (const { product, vulnerability, status, components } of documents.flatMap((d) => d.claims)) {
    if (product.ecosystem !== ecosystem || !same(product.name, name)) continue;
    for (const component of components.map(bare)) {
      const claim = `${vulnerability} in ${component}`;
      if (product.version === version) current.add(claim);
      else if (status === 'not_affected' && contained.has(component)) others.add(claim);
    }
  }
  return [...others].filter((claim) => !current.has(claim));
}

module.exports = { readDocuments, namedSubjects, documentsFor, unreviewed };
