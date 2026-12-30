// How Python packages and versions are named and compared.
'use strict';

const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,212}[A-Za-z0-9])?$/;
const VERSION = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/;
const PHASE = { alpha: 'a', beta: 'b', c: 'rc', pre: 'rc', preview: 'rc' };

// PEP 503: the one spelling that every other compares equal to.
const normalizeName = (name) => (NAME.test(name) ? name.toLowerCase().replace(/[-_.]+/g, '-') : null);

// PEP 440's normal form (`1.0-beta1` becomes `1.0b1`), for comparing two
// spellings of one version. Null when it is no version.
function normalizeVersion(version) {
  const m = VERSION.exec(String(version).trim().toLowerCase());
  if (!m) return null;
  const [, epoch, release, pre, preN, postOnly, post, postN, dev, devN, local] = m;
  const plain = (digits) => (digits || '0').replace(/^0+(?=\d)/, '');
  return [
    epoch && plain(epoch) !== '0' ? `${plain(epoch)}!` : '',
    release.split('.').map(plain).join('.'),
    pre ? `${PHASE[pre] ?? pre}${plain(preN)}` : '',
    postOnly || post ? `.post${plain(postOnly ?? postN)}` : '',
    dev ? `.dev${plain(devN)}` : '',
    local ? `+${local.split(/[-_.]/).map((p) => (/^\d+$/.test(p) ? plain(p) : p)).join('.')}` : '',
  ].join('');
}

// { name, version }, or null. The store looks a version up by the text it was
// published under. Most build tools publish the normal form, but hatchling the
// text of pyproject.toml: `written` is that one, where it is another. A registry
// that has one spelling of a version refuses the rest, so at most one exists.
function versionOf(name, version) {
  const [n, v] = [normalizeName(String(name)), normalizeVersion(version)];
  if (!n || !v) return null;
  const written = String(version).trim();
  return { name: n, version: v, ...(written === v ? {} : { written }) };
}

module.exports = { normalizeName, normalizeVersion, versionOf };
