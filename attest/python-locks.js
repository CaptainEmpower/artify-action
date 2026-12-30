// The packages that a Python lockfile other than uv.lock lists for a project,
// as a CycloneDX document. Read as data: no package manager, no interpreter and
// no network. Development groups and extras are left out, as uv's export does.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { versionOf, normalizeName } = require('./pypi-names.js');
const { satisfies, poetrySatisfies } = require('./pypi-ranges.js');
const { requirement, requirements } = require('./pypi-requirements.js');

const PYPI = /^https:\/\/(?:pypi\.org\/simple|pypi\.python\.org\/simple|files\.pythonhosted\.org)(?:\/|$)/;

// An index URL can carry a password, and the SBOM is published.
function publicUrl(text) {
  const url = URL.canParse(text) ? new URL(text) : null;
  if (!url || !/^https?:$/.test(url.protocol)) return null;
  return `${url.origin}${url.pathname}`;
}

// `index` is where it came from; `elsewhere` marks a git, URL or path source,
// which is no release of an index, so it gets no package URL.
function component({ name, version, index, elsewhere }) {
  const n = normalizeName(String(name ?? ''));
  if (!n) throw new Error(`'${name}' is not a Python package name`);
  if (elsewhere) return { type: 'library', 'bom-ref': `${n}@${version ?? 'source'}`, name: n, ...(version ? { version: String(version) } : {}) };
  const locked = versionOf(n, version ?? '');
  if (!locked) throw new Error(`${n} has no version`);
  const from = index && !PYPI.test(index) ? publicUrl(index) : null;
  const purl = `pkg:pypi/${n}@${encodeURIComponent(locked.version)}${from ? `?repository_url=${encodeURIComponent(from)}` : ''}`;
  return { type: 'library', 'bom-ref': purl, name: n, version: locked.version, purl };
}

// ------------------------------------------------------------- environment markers

// Only `extras` and `dependency_groups` are decided, for a plain install. Any
// other clause depends on the machine, and counts as true: an SBOM of a version
// covers every machine it can be installed on.
function installed(marker, groups) {
  const tokens = marker.match(/"[^"]*"|'[^']*'|[()]|[<>=!~]+|[\w.]+/g) ?? [];
  let at = 0;
  const literal = (t) => (/^["']/.test(t ?? '') ? t.slice(1, -1) : null);
  const either = () => { let v = both(); while (tokens[at] === 'or') { at += 1; v = both() || v; } return v; };
  const both = () => { let v = one(); while (tokens[at] === 'and') { at += 1; v = one() && v; } return v; };
  const one = () => {
    if (tokens[at] === '(') {
      at += 1;
      const v = either();
      if (tokens[at] !== ')') throw new Error(`cannot read the marker ${marker}`);
      at += 1;
      return v;
    }
    const left = tokens[at++];
    const not = tokens[at] === 'not';
    if (not) at += 1;
    const op = tokens[at++];
    const right = tokens[at++];
    if (right === undefined) throw new Error(`cannot read the marker ${marker}`);
    if (op === 'in' && right === 'dependency_groups') return groups.includes(literal(left)) !== not;
    if (op === 'in' && right === 'extras') return not;
    if (left === 'extra' || right === 'extra') return op === '!=';
    return true;
  };
  const v = either();
  if (at !== tokens.length) throw new Error(`cannot read the marker ${marker}`);
  return v;
}

// ---------------------------------------------------------------------- lockfiles

const list = (value) => (Array.isArray(value) ? value : value === undefined ? [] : [value]);
const table = (value) => (value && typeof value === 'object' && !Array.isArray(value) ? value : {});

// Poetry 2 says which groups need a package. Poetry 1 does not, so follow what
// the project requires.
function poetry(lock, manifest) {
  const packages = list(lock.package);
  const of = (p) => {
    const { type, url } = table(p.source);
    return component({ name: p.name, version: p.version, index: type === 'legacy' ? url : undefined, elsewhere: type !== undefined && type !== 'legacy' });
  };
  if (packages.length > 0 && packages.every((p) => p.groups !== undefined)) {
    // A package that an extra and a development group need is not `optional`; its marker says so.
    const markerOf = (p) => (typeof p.markers === 'string' ? p.markers : table(p.markers).main);
    return packages.filter((p) => p.groups.includes('main') && p.optional !== true && (!markerOf(p) || installed(markerOf(p), []))).map(of);
  }
  const byName = new Map();
  for (const p of packages) byName.set(normalizeName(p.name), [...(byName.get(normalizeName(p.name)) ?? []), p]);
  const seen = new Set();
  const found = new Set();
  const visit = (name, extras) => {
    const key = `${name}[${[...extras].sort()}]`;
    if (seen.has(key)) return;
    seen.add(key);
    for (const p of byName.get(name) ?? []) {
      found.add(p);
      const offered = new Map(Object.entries(table(p.extras)).map(([e, needs]) => [normalizeName(e), list(needs)]));
      const wanted = new Set();
      const asked = extras.map(normalizeName);
      // An extra can name others of the same package: `all = ["pkg[a,b]"]`.
      for (const e of asked) {
        for (const r of (offered.get(e) ?? []).map(requirement)) {
          if (r?.name === name) asked.push(...r.extras.map(normalizeName).filter((x) => !asked.includes(x)));
          else if (r) wanted.add(r.name);
        }
      }
      for (const [dep, spec] of Object.entries(table(p.dependencies))) {
        const n = normalizeName(dep);
        for (const s of list(spec)) if (s.optional !== true || wanted.has(n)) visit(n, list(s.extras));
      }
    }
  };
  for (const { name, extras } of declared(manifest)) visit(name, extras);
  return [...found].map(of);
}

function pdm(lock) {
  const packages = list(lock.package);
  if (!packages.every((p) => p.groups !== undefined)) throw new Error('it does not say which groups need a package; update it with PDM 2.8 or later');
  return packages.filter((p) => p.groups.includes('default')).map((p) => component({ ...p, elsewhere: Boolean(p.git ?? p.url ?? p.path) }));
}

function pylock(lock) {
  if (!/^1(\.|$)/.test(String(lock['lock-version']))) throw new Error(`its lock-version is ${lock['lock-version']}, not 1`);
  const groups = list(lock['default-groups']);
  return list(lock.packages).filter((p) => p.marker === undefined || installed(p.marker, groups))
    .map((p) => component({ ...p, elsewhere: Boolean(p.vcs ?? p.directory ?? p.archive) }));
}

function pipfile(lock) {
  const sources = list(lock._meta?.sources);
  const indexes = new Map(sources.map((s) => [s.name, s.url]));
  // Pipenv takes what names no index, and all that it needs, from the first.
  if (!lock.default) throw new Error('it has no default section');
  return Object.entries(lock.default).map(([name, p]) => component({
    name, version: p.version?.replace(/^===?/, ''), index: p.index === undefined ? sources[0]?.url : indexes.get(p.index), elsewhere: Boolean(p.git ?? p.file ?? p.path),
  }));
}

// What the manifest requires of every install, without groups, extras or
// anything that only some machines need.
function declared(manifest) {
  if (manifest.project?.dependencies) {
    return manifest.project.dependencies.map(requirement).filter(Boolean).map((r) => {
      const [range, marker] = r.rest.split(/;(.*)/s);
      return { ...r, ranges: [range.startsWith('@') ? '' : range], allows: satisfies, marked: marker !== undefined };
    });
  }
  return Object.entries(table(manifest.tool?.poetry?.dependencies)).filter(([name]) => normalizeName(name) !== 'python').flatMap(([name, spec]) => {
    const specs = list(spec).filter((s) => s.optional !== true);
    return specs.length === 0 ? [] : [{ name: normalizeName(name), extras: specs.flatMap((s) => list(s.extras)), ranges: specs.map((s) => (typeof s === 'string' ? s : s.version ?? '')), allows: poetrySatisfies, marked: specs.every((s) => s.markers || s.python || s.platform) }];
  });
}

const READERS = { 'poetry.lock': poetry, 'pdm.lock': pdm };

const PYLOCK = /^pylock(?:\..+)?\.toml$/;
const REQUIREMENTS = /\.txt$/;
const readsLock = (file) => [...Object.keys(READERS), 'Pipfile.lock'].includes(path.basename(file)) || PYLOCK.test(path.basename(file)) || REQUIREMENTS.test(file);

// Requirements that the project settles elsewhere on purpose: `replaced` ones
// may be locked at any version or not at all, and `local` ones come from a
// directory, git or a URL, where uv does not look at the range. In a uv
// workspace the root says so for its members.
function settled(manifests) {
  const [replaced, local] = [new Set(), new Set()];
  for (const { tool = {} } of manifests) {
    for (const key of ['override-dependencies', 'exclude-dependencies']) {
      for (const d of list(tool.uv?.[key])) replaced.add(requirement(d.name ?? d)?.name);
    }
    for (const name of Object.keys(table(tool.pdm?.resolution?.overrides))) replaced.add(normalizeName(name));
    for (const [name, from] of Object.entries(table(tool.uv?.sources))) {
      if (list(from).some((s) => s.path ?? s.workspace ?? s.git ?? s.url)) local.add(normalizeName(name));
    }
  }
  return { replaced, local };
}

// The SBOM against what pyproject.toml requires. `missing` and `outside` (locked
// at a version that the range does not allow) mean that the lockfile is older.
// With a marker both can be right, if no supported platform needs it: `skipped`
// and `unsure`. `root` is the manifest beside the lockfile, if it is another.
function compared(manifest, subject, bom, root = {}) {
  const versions = new Map();
  for (const c of bom.components ?? []) versions.set(normalizeName(c.name), [...(versions.get(normalizeName(c.name)) ?? []), c.version]);
  const { replaced, local } = settled([manifest, root]);
  const result = { missing: [], outside: [], skipped: [], unsure: [] };
  for (const d of declared(manifest).filter(({ name }) => name !== subject.name && !replaced.has(name))) {
    const locked = versions.get(d.name);
    if (!locked) result[d.marked ? 'skipped' : 'missing'].push(d.name);
    else if (!local.has(d.name) && !locked.some((v) => v === undefined || d.ranges.some((r) => d.allows(v, r)))) {
      result[d.marked ? 'unsure' : 'outside'].push(`${d.name} ${locked.join(' and ')} (pyproject.toml: ${d.ranges.join(' or ').trim()})`);
    }
  }
  return result;
}

// `toml` reads a TOML file. Returns { bom, doubt }: why the list may not be whole, if so.
function lockedSbom(subject, file, { manifest, toml, workspace }) {
  const base = path.basename(file);
  let packages;
  let doubt;
  if (base === 'Pipfile.lock') {
    let lock;
    try {
      lock = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      throw new Error('it is not valid JSON'); // the parser's own message quotes the file
    }
    packages = pipfile(lock);
  }
  else if (READERS[base]) packages = READERS[base](toml(file), manifest);
  else if (PYLOCK.test(base)) packages = pylock(toml(file));
  else {
    const read = requirements(file, workspace, subject.dir);
    packages = read.packages.map(component);
    if (!read.hashed) doubt = 'it has no hashes';
  }
  const components = [...new Map(packages.filter((c) => c.name !== subject.name).map((c) => [c['bom-ref'], c])).values()]
    .sort((a, b) => (a['bom-ref'] < b['bom-ref'] ? -1 : 1));
  const ref = `pkg:pypi/${subject.name}@${encodeURIComponent(subject.version)}`;
  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: { component: { type: 'library', 'bom-ref': ref, name: subject.name, version: subject.version, purl: ref } },
    components,
  };
  // These two can be made for one platform only, and do not say so.
  if (PYLOCK.test(base) || REQUIREMENTS.test(base)) {
    const { skipped } = compared(manifest, subject, bom);
    if (skipped.length > 0) doubt = `it lacks ${skipped.join(', ')}, which some platforms need`;
  }
  if (doubt) bom.compositions = [{ aggregate: 'unknown', assemblies: [ref] }];
  return { bom, doubt };
}

module.exports = { lockedSbom, readsLock, compared, installed };
