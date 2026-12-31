// Tests request.mjs and configure.mjs: runs each with fixed inputs, the second
// in a throwaway home directory, and checks the exchange body and the client
// configuration. Run: node --test artify-setup.test.mjs (just test runs it all).
//
// What the registries other than npm, pypi, cargo, maven, docker and generic get
// was also checked once against each real client (go, tofu, gem, bundle,
// composer, conan, dotnet, conda, micromamba, helm, R, ansible-galaxy,
// huggingface_hub) and a local copy of each registry; the cases below pin it.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { configure, ECOSYSTEMS } from './configure.mjs';
import { request } from './request.mjs';

const windows = process.platform === 'win32';
const read = (name) => fs.readFileSync(new URL(name, import.meta.url), 'utf8').replaceAll('\r\n', '\n');

/** Runs configure() in a home that starts with `files`. Clients on the PATH are never run. */
function run(inputs, { files = {}, home = fs.mkdtempSync(path.join(os.tmpdir(), 'artify-')), platform = 'linux' } = {}) {
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(home, name)), { recursive: true });
    fs.writeFileSync(path.join(home, name), text, { mode: 0o644 });
  }
  const exported = {};
  const logged = [];
  const result = {
    home,
    exported,
    logged,
    file: (name) => fs.readFileSync(path.join(home, name), 'utf8'),
    exists: (name) => fs.existsSync(path.join(home, name)),
    isPrivate(name) {
      // Windows has no such modes: the profile directory is what keeps others out.
      if (!windows) assert.equal(fs.statSync(path.join(home, name)).mode & 0o777, 0o600, `mode of ${name}`);
    },
  };
  try {
    configure(
      { HOME: home, USERPROFILE: home, PATH: '', ARTIFY_TOKEN: 'tok123', ...inputs },
      { setEnv: (name, value) => { exported[name] = value; }, log: (line) => logged.push(line), platform }
    );
  } catch (error) {
    result.error = error;
  }
  return result;
}
function ok(inputs, options) {
  const result = run(inputs, options);
  if (result.error) throw result.error;
  return result;
}
/** A refused input fails before anything is exported to later steps. */
function refused(inputs, message, options) {
  const result = run(inputs, options);
  assert.match(result.error?.message ?? 'no error', message);
  assert.deepEqual(result.exported, {});
  return result;
}
const on = (ecosystem, rest = {}) => ({ ECOSYSTEM: ecosystem, REGISTRY_URL: `https://${ecosystem}.artify.monster`, ...rest });

/**
 * Commands on a PATH of their own that record their arguments and standard input
 * and fail where `fails` matches. They are scripts, which Windows cannot run
 * without a shell, so the cases that use them run elsewhere.
 */
function stub(names, { fails = '^$', source = 'artify', goEnv = {} } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'artify-bin-'));
  const log = path.join(directory, 'log');
  for (const name of names) {
    fs.writeFileSync(path.join(directory, name), `#!${process.execPath}
const fs = require('fs');
const args = process.argv.slice(2).join(' ');
fs.appendFileSync(${JSON.stringify(log)}, ${JSON.stringify(name)} + ' ' + args + '\\n');
if (args.includes('--password-stdin')) fs.appendFileSync(${JSON.stringify(log)}, 'stdin ' + fs.readFileSync(0, 'utf8') + '\\n');
if (args === 'nuget list source') console.log('Registered Sources:\\n  1.  nuget.org [Enabled]\\n  2.  ${source} [Enabled]');
if (${JSON.stringify(name)} === 'go') fs.appendFileSync(${JSON.stringify(log)}, 'toolchain ' + process.env.GOTOOLCHAIN + '\\n');
if (new RegExp(${JSON.stringify(fails)}).test(args)) { console.error('stub failed: ' + args); process.exit(1); }
if (args.startsWith('env -json')) console.log(${JSON.stringify(JSON.stringify(goEnv))});
`, { mode: 0o755 });
  }
  return { PATH: directory, calls: () => fs.readFileSync(log, 'utf8') };
}
const posix = { skip: windows && 'the stub clients are scripts' };

// ---------------------------------------------------------------- npm, pypi, maven, generic, docker

test('npm: a scoped registry', () => {
  const r = ok(on('npm', { NPM_SCOPE: '@acme' }));
  assert.equal(r.file('.npmrc'), '@acme:registry=https://npm.artify.monster/\n//npm.artify.monster/:_authToken=tok123\n');
  r.isPrivate('.npmrc');
  assert.deepEqual(r.exported, {});
});
test('npm: no scope, a trailing slash, an empty layout, and an .npmrc that exists', () => {
  const r = ok({ ECOSYSTEM: 'npm', REGISTRY_URL: 'https://npm.artify.monster/', LAYOUT: '' }, { files: { '.npmrc': 'fund=false\n' } });
  assert.equal(r.file('.npmrc'), 'fund=false\nregistry=https://npm.artify.monster/\n//npm.artify.monster/:_authToken=tok123\n');
  r.isPrivate('.npmrc');
});
test('npm: the token is never in a file that others can read', () => {
  const chmod = fs.chmodSync;
  const seen = [];
  let direct;
  let linked;
  fs.chmodSync = (file, mode) => { seen.push(fs.readFileSync(file, 'utf8')); chmod(file, mode); };
  try {
    direct = ok(on('npm'), { files: { '.npmrc': 'fund=false' } });
    if (!windows) {
      const home = fs.mkdtempSync(path.join(os.tmpdir(), 'artify-'));
      fs.symlinkSync('real', path.join(home, '.npmrc'));
      linked = ok(on('npm'), { home, files: { real: '' } });
    }
  } finally {
    fs.chmodSync = chmod;
  }
  assert.ok(!seen.join().includes('tok123'));
  assert.equal(direct.file('.npmrc'), 'fund=false\nregistry=https://npm.artify.monster/\n//npm.artify.monster/:_authToken=tok123\n');
  if (linked) linked.isPrivate('real');
});
test('npm: writes the file that npm is told to read', () => {
  for (const name of ['NPM_CONFIG_USERCONFIG', 'npm_config_userconfig']) {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'artify-'));
    const r = ok(on('npm', { [name]: path.join(home, 'mine') }), { home });
    assert.match(r.file('mine'), /tok123/);
    assert.ok(!r.exists('.npmrc'));
  }
});
test('npm: path-prefix keeps the base path in the auth key', () => {
  const r = ok({ ECOSYSTEM: 'npm', REGISTRY_URL: 'https://api.example/t/acme', LAYOUT: 'path-prefix', NPM_SCOPE: '@acme' });
  assert.equal(r.file('.npmrc'), '@acme:registry=https://api.example/t/acme/npm/\n//api.example/t/acme/npm/:_authToken=tok123\n');
});
test('pypi, also with token-only', () => {
  const expected = {
    TWINE_USERNAME: '__token__',
    TWINE_PASSWORD: 'tok123',
    TWINE_REPOSITORY_URL: 'https://pypi.artify.monster/legacy/',
  };
  assert.deepEqual(ok(on('pypi')).exported, expected);
  assert.deepEqual(ok(on('pypi', { EXPORT: 'token-only' })).exported, expected);
  const prefixed = ok({ ECOSYSTEM: 'pypi', REGISTRY_URL: 'https://api.example/t/acme', LAYOUT: 'path-prefix' });
  assert.equal(prefixed.exported.TWINE_REPOSITORY_URL, 'https://api.example/t/acme/pypi/legacy/');
});
test('maven, also with token-only', () => {
  const expected = { ARTIFY_MAVEN_URL: 'https://maven.artify.monster/', ARTIFY_MAVEN_TOKEN: 'tok123' };
  assert.deepEqual(ok(on('maven')).exported, expected);
  assert.deepEqual(ok(on('maven', { EXPORT: 'token-only' })).exported, expected);
});
test('generic, agent and cocoapods export only the URL', () => {
  assert.deepEqual(ok(on('generic', { REGISTRY_URL: 'https://generic.artify.monster/' })).exported, { ARTIFY_REGISTRY_URL: 'https://generic.artify.monster' });
  assert.deepEqual(ok(on('agent', { REGISTRY_URL: 'https://agents.artify.monster/t/acme/' })).exported, { ARTIFY_AGENT_URL: 'https://agents.artify.monster/t/acme' });
  assert.deepEqual(ok(on('cocoapods')).exported, { ARTIFY_COCOAPODS_URL: 'https://cocoapods.artify.monster' });
});
test('docker logs in with the token on standard input', posix, () => {
  const { PATH, calls } = stub(['docker']);
  assert.deepEqual(ok(on('docker', { PATH })).exported, {});
  assert.equal(calls(), 'docker login docker.artify.monster -u oidc --password-stdin\nstdin tok123\n');
});

// ---------------------------------------------------------------- cargo

const CARGO_PROVIDER = { CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS: 'cargo:token' };
test('cargo writes the index and the token to files, and only the provider to the environment', () => {
  const r = ok(on('cargo'));
  assert.equal(r.file('.cargo/config.toml'), '[registries.artify]\nindex = "sparse+https://cargo.artify.monster/"\n');
  assert.equal(r.file('.cargo/credentials.toml'), '[registries.artify]\ntoken = "tok123"\n');
  r.isPrivate('.cargo/credentials.toml');
  assert.deepEqual(r.exported, CARGO_PROVIDER);
  const prefixed = ok({ ECOSYSTEM: 'cargo', REGISTRY_URL: 'https://api.example/t/acme', LAYOUT: 'path-prefix' });
  assert.match(prefixed.file('.cargo/config.toml'), /"sparse\+https:\/\/api\.example\/t\/acme\/cargo\/"/);
});
test('cargo: the registry name and CARGO_HOME', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'artify-'));
  const r = ok(on('cargo', { CARGO_REGISTRY_NAME: 'artify-default', CARGO_HOME: path.join(home, 'custom') }), { home });
  assert.ok(!r.exists('.cargo'));
  assert.match(r.file('custom/config.toml'), /^\[registries\.artify-default\]\n/);
  assert.equal(r.file('custom/credentials.toml'), '[registries.artify-default]\ntoken = "tok123"\n');
  r.isPrivate('custom/credentials.toml');
});
test('cargo: token-only writes the credential and the provider, and no config', () => {
  const r = ok(on('cargo', { EXPORT: 'token-only', CARGO_REGISTRY_NAME: 'captain' }));
  assert.ok(!r.exists('.cargo/config.toml'));
  assert.equal(r.file('.cargo/credentials.toml'), '[registries.captain]\ntoken = "tok123"\n');
  r.isPrivate('.cargo/credentials.toml');
  assert.deepEqual(r.exported, CARGO_PROVIDER);
});
test('cargo: an update replaces our table and keeps the others', () => {
  const before = `# [registries.captain]
[registries.other]
token = "other-tok"

  [registries.captain]  # old token
token = "stale-tok"

[registries.captain-staging]
token = "staging-tok"
`;
  const r = ok(on('cargo', { ARTIFY_TOKEN: 'fresh-tok', CARGO_REGISTRY_NAME: 'captain', EXPORT: 'token-only' }), { files: { '.cargo/credentials.toml': before } });
  assert.equal(r.file('.cargo/credentials.toml'), `# [registries.captain]
[registries.other]
token = "other-tok"

[registries.captain-staging]
token = "staging-tok"
[registries.captain]
token = "fresh-tok"
`);
  r.isPrivate('.cargo/credentials.toml');
});
test('cargo: a second run, or a config.toml without a final newline, leaves one table', () => {
  const r = ok(on('cargo'), { files: { '.cargo/config.toml': '[net]\nretry = 3' } });
  const once = '[net]\nretry = 3\n[registries.artify]\nindex = "sparse+https://cargo.artify.monster/"\n';
  assert.equal(r.file('.cargo/config.toml'), once);
  assert.equal(ok(on('cargo'), { home: r.home }).file('.cargo/config.toml'), once);
});
test('cargo: replaces quoted and spaced TOML headers', () => {
  for (const header of ['[registries."captain"]', "[registries.'captain']", '[ registries . captain ]', '["registries"."captain"]']) {
    const r = ok(on('cargo', { CARGO_REGISTRY_NAME: 'captain', EXPORT: 'token-only' }), { files: { '.cargo/credentials.toml': `${header}\ntoken = "stale-tok"\n` } });
    assert.equal(r.file('.cargo/credentials.toml'), '[registries.captain]\ntoken = "tok123"\n', header);
  }
});
test('cargo: updates the legacy credentials file when there is one', () => {
  const r = ok(on('cargo'), { files: { '.cargo/credentials': '[registries.other]\ntoken = "o"\n[registries.artify]\ntoken = "stale"\n' } });
  assert.ok(!r.exists('.cargo/credentials.toml'));
  assert.equal(r.file('.cargo/credentials'), '[registries.other]\ntoken = "o"\n[registries.artify]\ntoken = "tok123"\n');
  r.isPrivate('.cargo/credentials');
});
test('cargo: escapes TOML metacharacters in the token', () => {
  const r = ok(on('cargo', { ARTIFY_TOKEN: 'tok"with\\chars' }));
  assert.equal(r.file('.cargo/credentials.toml'), '[registries.artify]\ntoken = "tok\\"with\\\\chars"\n');
});
test('cargo: a malformed registry name writes nothing, with token-only too', () => {
  for (const EXPORT of ['true', 'token-only']) {
    assert.ok(!refused(on('cargo', { CARGO_REGISTRY_NAME: 'Artify]', EXPORT }), /cargo-registry-name must match/).exists('.cargo'));
  }
});

// ---------------------------------------------------------------- ansible, go, conda and netrc

test('ansible', () => {
  assert.deepEqual(ok(on('ansible', { REGISTRY_URL: 'https://ansible.artify.monster/t/acme' })).exported, {
    ANSIBLE_GALAXY_SERVER_LIST: 'artify',
    ANSIBLE_GALAXY_SERVER_ARTIFY_URL: 'https://ansible.artify.monster/t/acme/',
    ANSIBLE_GALAXY_SERVER_ARTIFY_TOKEN: 'tok123',
  });
});
test('ansible and go need the tenant in the URL', () => {
  for (const ecosystem of ['ansible', 'go']) {
    for (const slash of ['', '/', '//']) {
      const r = refused({ ECOSYSTEM: ecosystem, REGISTRY_URL: `https://${ecosystem}.artify.monster${slash}` }, new RegExp(`needs the tenant for ${ecosystem}`));
      assert.ok(!r.exists('.netrc'));
    }
  }
});
const GO = { ECOSYSTEM: 'go', REGISTRY_URL: 'https://go.artify.monster/acme/' };
test('go puts Artify before the public proxy, and the token in ~/.netrc', () => {
  const r = ok(GO);
  assert.deepEqual(r.exported, { GOPROXY: 'https://go.artify.monster/acme,https://proxy.golang.org,direct' });
  assert.equal(r.file('.netrc'), 'machine go.artify.monster login token password tok123\n');
  r.isPrivate('.netrc');
});
test('go: token-only writes the credential and no proxy', () => {
  const r = ok({ ...GO, EXPORT: 'token-only' });
  assert.deepEqual(r.exported, {});
  assert.equal(r.file('.netrc'), 'machine go.artify.monster login token password tok123\n');
});
test('go: go-private keeps modules from the public checksum database, with token-only too', () => {
  const GO_PRIVATE = ' github.com/acme/*, example.com/~x\n';
  assert.equal(ok({ ...GO, GO_PRIVATE }).exported.GONOSUMDB, 'github.com/acme/*,example.com/~x');
  assert.deepEqual(ok({ ...GO, GO_PRIVATE, EXPORT: 'token-only' }).exported, { GONOSUMDB: 'github.com/acme/*,example.com/~x' });
  // What the job has already set stays, once.
  const set = { GONOSUMDB: 'corp.example,github.com/acme/*' };
  assert.equal(ok({ ...GO, ...set, GO_PRIVATE }).exported.GONOSUMDB, 'corp.example,github.com/acme/*,example.com/~x');
});
test('go: go-private takes any pattern that can match a module', () => {
  for (const GO_PRIVATE of ['github.com/acme', '*.corp.example', 'github.com/Acme/ap?', 'example.com/a_b/v2']) {
    assert.equal(ok({ ...GO, GO_PRIVATE }).exported.GONOSUMDB, GO_PRIVATE);
  }
  assert.equal(ok({ ...GO, GO_PRIVATE: 'github.com/acme/' }).exported.GONOSUMDB, 'github.com/acme');
});
test('go: go-private refuses what cannot match a module, and writes nothing', () => {
  const urls = ['https://github.com/acme', '/acme', 'github.com//acme', '/', 'github.com/[acme', 'a"b'];
  const paths = ['github.com/acme/...', './acme', '../acme', 'GitHub.com/acme/*', 'acme/*', 'github.com/acme./x', '-github.com/acme'];
  for (const wrong of [...urls, ...paths]) {
    for (const GO_PRIVATE of [wrong, `github.com/acme/*, ${wrong}`]) {
      assert.ok(!refused({ ...GO, GO_PRIVATE }, /go-private must be module paths/).exists('.netrc'));
    }
  }
});
test('go: go-private adds to what go already keeps private', () => {
  const GO_PRIVATE = 'github.com/acme/*';
  const exported = (set) => ok({ ...GO, GO_PRIVATE, ...set }).exported.GONOSUMDB;
  // GOPRIVATE is the default of GONOSUMDB, and only the default.
  assert.equal(exported({ GOPRIVATE: 'corp.example' }), 'corp.example,github.com/acme/*');
  assert.equal(exported({ GOPRIVATE: 'corp.example', GONOSUMDB: 'other.example' }), 'other.example,github.com/acme/*');
});
test('go: an installed go says what it already keeps private, as `go env -w` may have set it', posix, () => {
  const GO_PRIVATE = 'github.com/acme/*';
  const { PATH, calls } = stub(['go'], { goEnv: { GONOSUMDB: 'stored.example', GONOPROXY: 'github.com/acme' } });
  const r = ok({ ...GO, GO_PRIVATE, PATH, GOTOOLCHAIN: 'auto' });
  assert.equal(r.exported.GONOSUMDB, 'stored.example,github.com/acme/*');
  assert.match(r.logged.join('\n'), /::warning::/);
  assert.equal(calls(), 'go env -json GONOSUMDB GONOPROXY\ntoolchain local\n');
  // A go that fails leaves the environment.
  const broken = stub(['go'], { fails: '^env' });
  assert.equal(ok({ ...GO, GO_PRIVATE, PATH: broken.PATH, GOPRIVATE: 'corp.example' }).exported.GONOSUMDB, 'corp.example,github.com/acme/*');
  // Without the input go is not asked.
  const unused = stub(['go'], { fails: '' });
  ok({ ...GO, PATH: unused.PATH });
  assert.throws(unused.calls, /ENOENT/);
});
test('go: warns when go skips Artify for a private module', () => {
  const logged = (set) => ok({ ...GO, GO_PRIVATE: 'github.com/acme/*', ...set }).logged.join('\n');
  for (const pattern of ['github.com/acme/*', 'github.com/acme', 'github.com/', '*.com', 'other.example,github.com/ac?e', 'github.com/[ab]cme', 'github.com/[^b]cme/*', 'github.com/acme/*/*']) {
    assert.match(logged({ GOPRIVATE: pattern }), /::warning::.* covers modules of github\.com\/acme\/\*,/);
    assert.match(logged({ GONOPROXY: pattern }), /::warning::/);
  }
  assert.doesNotMatch(logged({}), /::warning::/);
  for (const pattern of ['other.example', 'githubXcom', 'github.com/acme/*/x', 'github.com/ac', 'github.com/[b]cme', 'github.com/[b-a]cme', 'github.com/[a-]cme', 'github.com/[-a]cme', 'github.com/[^]cme', 'github.com/[\\w]cme', 'github.com/acme/?', 'github.com/acme/[^b]', 'other.example github.com/acme', 'other.example, github.com/acme', '']) assert.doesNotMatch(logged({ GOPRIVATE: pattern }), /::warning::/);
  // The input has wildcards too.
  assert.match(logged({ GO_PRIVATE: 'github.com/a?', GOPRIVATE: 'github.com/a?' }), /::warning::/);
  assert.doesNotMatch(logged({ GO_PRIVATE: 'github.com/*', GOPRIVATE: 'github.com/?' }), /::warning::/);
  // GONOPROXY replaces GOPRIVATE here: this is how go is told to use a private proxy.
  assert.doesNotMatch(logged({ GOPRIVATE: 'github.com/acme/*', GONOPROXY: 'none' }), /::warning::/);
});
test('go with a port writes both names go may look for, once', () => {
  const inputs = { ECOSYSTEM: 'go', REGISTRY_URL: 'https://go.example:8443/acme' };
  const { home } = ok(inputs);
  assert.equal(ok(inputs, { home }).file('.netrc'), 'machine go.example:8443 login token password tok123\nmachine go.example login token password tok123\n');
});
// Without the blank line that ends a macro, Python and conda refuse the file.
test('netrc: keeps a macro at the end of the file whole', () => {
  const r = ok(on('conda'), { files: { '.netrc': 'machine a.example login a password b\nmacdef init\ncd /pub\n\n' } });
  assert.equal(r.file('.netrc'), 'machine conda.artify.monster login token password tok123\nmachine a.example login a password b\nmacdef init\ncd /pub\n\n');
  // White space alone does not end one.
  const spaces = ok(on('conda'), { files: { '.netrc': 'macdef init\ncd /\n  \n\n' } });
  assert.ok(spaces.file('.netrc').endsWith('macdef init\ncd /\n  \n\n'));
});
// Clients read one file each, so a second one would hide the caller's entries.
test('netrc: uses the file the caller has, and names it where a client would not find it', () => {
  const own = 'machine git.example login u password p\n';
  for (const platform of ['linux', 'win32']) {
    for (const [ecosystem, inputs] of [['go', GO], ['conda', on('conda')]]) {
      for (const [names, expected] of [
        [[], '.netrc'],
        [['.netrc'], '.netrc'],
        [['_netrc'], '_netrc'],
        [['.netrc', '_netrc'], ecosystem === 'go' && platform === 'win32' ? '_netrc' : '.netrc'],
      ]) {
        const what = `${ecosystem} on ${platform} with ${names.join(' and ') || 'neither'}`;
        const r = ok(inputs, { platform, files: Object.fromEntries(names.map((name) => [name, own])) });
        assert.match(r.file(expected), /password tok123\n/, what);
        assert.deepEqual(fs.readdirSync(r.home).sort(), [...new Set([...names, expected])].sort(), what);
        for (const name of names) assert.ok(r.file(name).endsWith(own), what);
        const found = names.length === 2 || (platform === 'linux' && expected === '.netrc');
        const named = found ? undefined : path.join(r.home, expected);
        assert.equal(r.exported.NETRC, named, what);
      }
    }
  }
  // It may be set for the action's step alone, or be empty, which Python takes for a name.
  const mine = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'artify-')), 'mine');
  assert.equal(ok({ ...GO, NETRC: mine }).exported.NETRC, mine);
  const empty = ok(on('conda', { NETRC: '' }));
  assert.equal(empty.exported.NETRC, path.join(empty.home, '.netrc'));
});
test('on Windows the home directory is USERPROFILE, but for npm and gem', () => {
  const [home, profile] = [0, 1].map(() => fs.mkdtempSync(path.join(os.tmpdir(), 'artify-')));
  for (const inputs of [GO, on('cargo')]) ok({ ...inputs, USERPROFILE: profile }, { home, platform: 'win32' });
  assert.deepEqual(fs.readdirSync(profile).sort(), ['.cargo', '.netrc']);
  for (const name of ['npm', 'rubygems']) ok(on(name, { USERPROFILE: profile }), { home, platform: 'win32' });
  assert.deepEqual(fs.readdirSync(home).sort(), ['.gem', '.npmrc']);
});
test("the caller's own lines keep every byte", () => {
  const own = Buffer.concat([Buffer.from('# '), Buffer.from([0xe9, 0xc3, 0xa0]), Buffer.from('\n')]);
  const cases = [
    ['.netrc', on('conda'), Buffer.concat([Buffer.from('machine git.example login u password p'), Buffer.from([0xe9, 0xa0]), Buffer.from('q\u00e0\n')])],
    ['.npmrc', on('npm'), own],
    ['.gem/credentials', on('rubygems'), own],
    ['.cargo/config.toml', on('cargo'), own],
    ['.cargo/credentials.toml', on('cargo'), own],
  ];
  for (const [name, inputs, text] of cases) {
    const r = ok(inputs, { files: { [name]: text } });
    assert.ok(fs.readFileSync(path.join(r.home, name)).includes(text), name);
  }
});
test('Windows line ends and white space stay as they are', () => {
  const netrc = 'machine a.example\r\n login a \r\n password A\r\nmacdef m\r\ncd /\r\n\r\n# t \r\n\r\n';
  const old = `${netrc}machine conda.artify.monster login token password old\r\n`;
  assert.ok(ok(on('conda'), { files: { '.netrc': old } }).file('.netrc').endsWith(`tok123\n${netrc}`));
  const gem = '---\r\n:k: v\r\n';
  assert.ok(ok(on('rubygems'), { files: { '.gem/credentials': gem } }).file('.gem/credentials').startsWith(gem));
});
test('cargo: keeps the comments above the next table, and text that looks like ours', () => {
  const text = '[alias]\nx = """\n[registries.artify]\n"""\n\n# my note\n[net] # """\nretry = 3\n';
  const old = '[registries.artify]\nindex = "old"\n# old\ntoken = "old"\n\n';
  const r = ok(on('cargo'), { files: { '.cargo/config.toml': `${old}${text}` } });
  assert.equal(r.file('.cargo/config.toml'), `${text}[registries.artify]\nindex = "sparse+https://cargo.artify.monster/"\n`);
});
test('refuses a registry-url that is not ASCII', () => refused(on('conda', { REGISTRY_URL: 'https://conda.ex\u00e4mple' }), /must be ASCII/));
test('refuses a credentials file that is not a file, and one it cannot replace is written in place', { skip: windows }, () => {
  // As NETRC=/dev/null, which root could replace; a directory is safe to try.
  refused({ ...GO, NETRC: fs.mkdtempSync(path.join(os.tmpdir(), 'artify-')) }, /not a regular file/);
  const rename = fs.renameSync;
  fs.renameSync = () => { throw Object.assign(new Error('busy'), { code: 'EBUSY' }); }; // a file mounted on its own
  try {
    const r = ok(on('npm'), { files: { '.npmrc': 'fund=false\n' } });
    assert.match(r.file('.npmrc'), /^fund=false\nregistry=.*\n.*tok123\n$/);
    r.isPrivate('.npmrc');
    assert.deepEqual(fs.readdirSync(r.home), ['.npmrc']);
  } finally {
    fs.renameSync = rename;
  }
});
test('conda, and a second ecosystem in the same file', () => {
  const r = ok(on('conda', { REGISTRY_URL: 'https://conda.artify.monster/' }));
  assert.deepEqual(r.exported, { ARTIFY_CONDA_CHANNEL: 'https://conda.artify.monster' });
  r.isPrivate('.netrc');
  assert.equal(ok(GO, { home: r.home }).file('.netrc'),
    'machine go.artify.monster login token password tok123\nmachine conda.artify.monster login token password tok123\n');
});
// go uses the first entry for a host and conda the last, so none may stay.
test('netrc: replaces every entry for the host, in any form, and keeps the rest', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'artify-'));
  const before = `# machine conda.artify.monster
machine a.example login machine password conda.artify.monster
machine conda.artify.monster
  login token
  password old

machine b.example login b password b machine
  conda.artify.monster login x password y macdef init
machine conda.artify.monster

machine conda.artify.monster.example login token password y
machine conda.artify.monster login token password old
default login d password d
`;
  const r = ok(on('conda', { REGISTRY_URL: 'https://conda.artify.monster:8443', NETRC: path.join(home, 'mine') }), { home, files: { mine: before } });
  assert.ok(!r.exists('.netrc'));
  assert.equal(r.file('mine'), `machine conda.artify.monster login token password tok123
# machine conda.artify.monster
machine a.example login machine password conda.artify.monster

machine b.example login b password b
 macdef init
machine conda.artify.monster

machine conda.artify.monster.example login token password y
default login d password d
`);
  r.isPrivate('mine');
});
test('netrc: is written through a symbolic link', { skip: windows && 'a link needs a privilege there' }, () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'artify-'));
  fs.symlinkSync('real', path.join(home, '.netrc'));
  const first = ok(on('conda'), { home }); // a link to a file that is not there yet
  first.isPrivate('real');
  fs.writeFileSync(path.join(home, 'real'), 'machine a.example login a password a\n');
  fs.chmodSync(path.join(home, 'real'), 0o644);
  const r = ok(on('conda'), { home });
  assert.ok(fs.lstatSync(path.join(home, '.netrc')).isSymbolicLink());
  assert.equal(r.file('real'), 'machine conda.artify.monster login token password tok123\nmachine a.example login a password a\n');
  r.isPrivate('real');
  assert.deepEqual(fs.readdirSync(home).sort(), ['.netrc', 'real']);
});

// ---------------------------------------------------------------- the registries that are all environment

test('huggingface and rhub', () => {
  assert.deepEqual(ok(on('huggingface', { REGISTRY_URL: 'https://huggingface.artify.monster/' })).exported, { HF_ENDPOINT: 'https://huggingface.artify.monster', HF_TOKEN: 'tok123' });
  assert.deepEqual(ok(on('rhub', { REGISTRY_URL: 'https://rhub.artify.monster/' })).exported, { ARTIFY_RHUB_URL: 'https://rhub.artify.monster', ARTIFY_RHUB_TOKEN: 'tok123' });
});
// Never GEM_HOST_API_KEY: gem sends that to any host a gemspec names.
test('rubygems binds the key to the host, and names the Bundler variable after it', () => {
  const r = ok({ ECOSYSTEM: 'rubygems', REGISTRY_URL: 'https://ruby-gems.artify.monster:8443/' });
  assert.deepEqual(r.exported, {
    RUBYGEMS_HOST: 'https://ruby-gems.artify.monster:8443',
    BUNDLE_RUBY___GEMS__ARTIFY__MONSTER: 'token:tok123',
  });
  assert.equal(r.file('.gem/credentials'), '---\nhttps://ruby-gems.artify.monster:8443: tok123\n');
  r.isPrivate('.gem/credentials');
  assert.ok(!r.logged.some((line) => line.startsWith('::warning::')));
});
test('rubygems keeps the other keys, and warns of a key that would win', () => {
  const before = '---\n:rubygems_api_key: x\n"https://rubygems.artify.monster": old\nhttps://rubygems.artify.monster.example: y\n';
  const r = ok(on('rubygems', { GEM_HOST_API_KEY: 'other' }), { files: { '.gem/credentials': before } });
  assert.equal(r.file('.gem/credentials'), '---\n:rubygems_api_key: x\nhttps://rubygems.artify.monster.example: y\nhttps://rubygems.artify.monster: tok123\n');
  assert.match(r.logged[0], /^::warning::GEM_HOST_API_KEY is set/);
});
test('rubygems uses the XDG file when that is the one gem reads', () => {
  const own = '---\n:rubygems_api_key: mine\n';
  const xdg = '.local/share/gem/credentials';
  const r = ok(on('rubygems'), { files: { [xdg]: own } });
  assert.ok(!r.exists('.gem'));
  assert.equal(r.file(xdg), `${own}https://rubygems.artify.monster: tok123\n`);
  r.isPrivate(xdg);
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'artify-'));
  const moved = ok(on('rubygems', { XDG_DATA_HOME: path.join(home, 'data') }), { home, files: { 'data/gem/credentials': own } });
  assert.match(moved.file('data/gem/credentials'), /tok123/);
  // gem looks for the user's gems in ~/.gem as soon as that exists.
  const gems = ok(on('rubygems'), { files: { '.local/share/gem/ruby/3.3.0/gems/mine/a.rb': '' } });
  assert.ok(!gems.exists('.gem'));
  assert.match(gems.file(xdg), /tok123/);
  const both = ok(on('rubygems'), { files: { [xdg]: own, '.gem/credentials': '---\n' } });
  assert.equal(both.file(xdg), own);
  assert.match(both.file('.gem/credentials'), /tok123/);
});
test('terraform names the variable after the host, and refuses what it cannot address', () => {
  assert.deepEqual(ok({ ECOSYSTEM: 'terraform', REGISTRY_URL: 'https://tf-modules.artify.monster/' }).exported, { TF_TOKEN_tf__modules_artify_monster: 'tok123' });
  refused({ ECOSYSTEM: 'terraform', REGISTRY_URL: 'https://terraform.example:8443' }, /with a port/);
  refused({ ECOSYSTEM: 'terraform', REGISTRY_URL: 'https://api.example/t/acme' }, /a host of its own/);
  refused({ ECOSYSTEM: 'terraform', REGISTRY_URL: 'https://api.example', LAYOUT: 'path-prefix' }, /a host of its own/);
});
test('packagist adds to COMPOSER_AUTH, and drops a bearer token for the same host', () => {
  const auth = (COMPOSER_AUTH) => JSON.parse(ok(on('packagist', { COMPOSER_AUTH })).exported.COMPOSER_AUTH);
  const ours = { 'packagist.artify.monster': { username: 'token', password: 'tok123' } };
  assert.deepEqual(auth(''), { 'http-basic': ours });
  const other = { 'other.example': { username: 'u', password: 'p' } };
  assert.deepEqual(auth(JSON.stringify({ 'github-oauth': { 'github.com': 'gh' }, 'http-basic': other })), { 'github-oauth': { 'github.com': 'gh' }, 'http-basic': { ...other, ...ours } });
  assert.deepEqual(auth('{"bearer":{"packagist.artify.monster":"old","other.example":"b"}}'), { bearer: { 'other.example': 'b' }, 'http-basic': ours });
  for (const COMPOSER_AUTH of ['{broken', '"text"', '[]', 'null']) refused(on('packagist', { COMPOSER_AUTH }), /not a JSON object/);
});

// ---------------------------------------------------------------- the registries whose client is run

const NUGET = { ECOSYSTEM: 'nuget', REGISTRY_URL: 'https://nuget.artify.monster/t/acme' };
const NUGET_INDEX = 'https://nuget.artify.monster/t/acme/v3/index.json';
const NUGET_ENV = { NuGetPackageSourceCredentials_artify: 'Username=token;Password=tok123;ValidAuthenticationTypes=Basic' };
const CONAN_ENV = { CONAN_LOGIN_USERNAME_ARTIFY: 'token', CONAN_PASSWORD_ARTIFY: 'tok123' };
test('conan adds the remote first and logs in to it alone', posix, () => {
  const { PATH, calls } = stub(['conan']);
  assert.deepEqual(ok(on('conan', { PATH, REGISTRY_URL: 'https://conan.artify.monster/' })).exported, CONAN_ENV);
  assert.equal(calls(), 'conan remote add artify https://conan.artify.monster --index 0 --force\n');
});
test('helm gets the token on standard input', posix, () => {
  const { PATH, calls } = stub(['helm']);
  assert.deepEqual(ok(on('helm', { PATH })).exported, {});
  assert.equal(calls(), 'helm repo add artify https://helm.artify.monster --username token --password-stdin --force-update\nstdin tok123\n');
});
test('nuget keeps the token off the command line', posix, () => {
  const { PATH, calls } = stub(['dotnet']);
  assert.deepEqual(ok({ ...NUGET, PATH }).exported, NUGET_ENV);
  assert.equal(calls(), `dotnet nuget add source ${NUGET_INDEX} --name artify\ndotnet nuget list source\n`);
});
test('nuget updates a source added by an earlier step or by the repository', posix, () => {
  const { PATH, calls } = stub(['dotnet'], { fails: '^nuget add ' });
  assert.deepEqual(ok({ ...NUGET, PATH }).exported, NUGET_ENV);
  assert.match(calls(), new RegExp(`\ndotnet nuget update source artify --source ${NUGET_INDEX}\n`));
});
// The variable's name has the case of `artify`: NuGet would send an empty
// credential for a source named Artify.
test('nuget refuses a source named in other letter case, and shows why add failed', posix, () => {
  refused({ ...NUGET, PATH: stub(['dotnet'], { source: 'Artify' }).PATH }, /in other letter case/);
  refused({ ...NUGET, PATH: stub(['dotnet'], { fails: '(add|update)' }).PATH }, /stub failed: nuget add source/);
});
test('a client that fails exports no token', posix, () => {
  const { PATH } = stub(['conan', 'docker', 'dotnet', 'helm'], { fails: '' });
  for (const ecosystem of ['conan', 'docker', 'helm', 'nuget']) refused(on(ecosystem, { PATH }), /failed/);
});
test('a missing client is named', () => {
  const PATH = fs.mkdtempSync(path.join(os.tmpdir(), 'artify-'));
  for (const [ecosystem, command] of Object.entries({ conan: 'conan', docker: 'docker', helm: 'helm', nuget: 'dotnet' })) {
    refused(on(ecosystem, { PATH }), new RegExp(`needs \`${command}\` on the PATH`));
  }
});
test('conan and nuget need no client with token-only', () => {
  assert.deepEqual(ok(on('conan', { EXPORT: 'token-only' })).exported, CONAN_ENV);
  assert.deepEqual(ok({ ...NUGET, EXPORT: 'token-only' }).exported, NUGET_ENV);
});

// ---------------------------------------------------------------- every ecosystem

test('token-only changes nothing where no client config is written', () => {
  for (const ecosystem of ['ansible', 'conda', 'huggingface', 'packagist', 'rhub', 'rubygems', 'terraform']) {
    const inputs = on(ecosystem);
    if (ecosystem === 'ansible') inputs.REGISTRY_URL += '/t/acme';
    const state = (r) => [r.exported, ...['.netrc', '.gem/credentials'].map((name) => r.exists(name) && r.file(name))];
    const full = state(ok(inputs));
    assert.match(JSON.stringify(full), /tok123/, ecosystem);
    assert.deepEqual(state(ok({ ...inputs, EXPORT: 'token-only' })), full, ecosystem);
  }
});
// Where the credential lives inside the client config file, a CLI login, or
// ARTIFY_TOKEN itself, token-only is refused rather than quietly doing nothing.
test('token-only is refused where the credential cannot go without client config', () => {
  for (const ecosystem of ['agent', 'cocoapods', 'docker', 'generic', 'helm', 'npm']) {
    const r = refused(on(ecosystem, { EXPORT: 'token-only' }), new RegExp(`not available for ${ecosystem}`));
    assert.deepEqual(fs.readdirSync(r.home), []);
  }
});
test('path-prefix appends the ecosystem', () => {
  const at = (ecosystem, REGISTRY_URL) => ok({ ECOSYSTEM: ecosystem, REGISTRY_URL, LAYOUT: 'path-prefix' }).exported;
  assert.equal(at('huggingface', 'https://api.example/t/acme').HF_ENDPOINT, 'https://api.example/t/acme/huggingface');
  assert.match(at('go', 'https://api.example').GOPROXY, /^https:\/\/api\.example\/go,/);
});
test('refuses an input it does not know, for every ecosystem', () => {
  refused(on('gradle'), /unknown ecosystem/);
  refused(on('constructor'), /unknown ecosystem/);
  refused(on('npm', { REGISTRY_URL: 'npm.artify.monster' }), /must start with https:\/\//);
  refused(on('npm', { NPM_SCOPE: 'acme' }), /scope must look like/);
  refused(on('huggingface', { REGISTRY_URL: 'https://huggingface.artify.monster\nPATH=/evil' }), /contains white space/);
  refused(on('conda', { ARTIFY_TOKEN: 'a\nmachine evil' }), /line break/);
  for (const name of ['ECOSYSTEM', 'REGISTRY_URL', 'ARTIFY_TOKEN']) refused(on('npm', { [name]: '' }), new RegExp(`${name} is required`));
  for (const ecosystem of ECOSYSTEMS) {
    assert.deepEqual(fs.readdirSync(refused(on(ecosystem, { LAYOUT: 'flat' }), /unknown layout/).home), []);
    // `false` means the action skips the step entirely, so configure() never sees it.
    for (const EXPORT of ['false', 'yes']) refused(on(ecosystem, { EXPORT }), /export must be/);
  }
});
// One list in three places: what configure.mjs takes, and what action.yml and
// README.md document.
test('every ecosystem is documented', () => {
  assert.equal(ECOSYSTEMS.length, 19);
  const input = read('action.yml').match(/\n {2}ecosystem:\n([\s\S]*?)\n {2}[a-z]/)[1];
  for (const ecosystem of ECOSYSTEMS) {
    assert.match(input, new RegExp(`\\b${ecosystem}\\b`), `${ecosystem} in action.yml`);
    const rows = read('README.md').match(new RegExp(`^\\| \`?${ecosystem}\`? +\\|`, 'gm')) ?? [];
    assert.ok(rows.length >= 2, `${ecosystem} is not in both README tables`);
  }
});

// ---------------------------------------------------------------- request.mjs

test('request: direct mode sends no body, and an empty export is the default', () => {
  assert.deepEqual(request({}), { export: 'true', body: '' });
  assert.deepEqual(request({ EXPORT: '', TOKEN_MODE: '' }), { export: 'true', body: '' });
  assert.deepEqual(request({ EXPORT: 'token-only' }), { export: 'token-only', body: '' });
});
test('request: the exchange body', () => {
  const exchange = (inputs) => request({ TOKEN_MODE: 'exchange', ...inputs });
  assert.deepEqual(exchange({}), { export: 'true', body: '{}' });
  assert.deepEqual(exchange({ EXPORT: 'false', SCOPES: 'packages:read' }), { export: 'false', body: '{"scopes":["packages:read"]}' });
  assert.equal(exchange({ SCOPES: ' packages:read, packages:write ', TTL_SECONDS: '600' }).body, '{"scopes":["packages:read","packages:write"],"ttl_seconds":600}');
  assert.equal(exchange({ SCOPES: 'packages:read\npackages:write,, *:read' }).body, '{"scopes":["packages:read","packages:write","*:read"]}');
});
test('request: refuses what it cannot ask for', () => {
  const rejects = (inputs, message) => assert.throws(() => request(inputs), message);
  rejects({ SCOPES: 'packages:read' }, /scopes needs token-mode: exchange/);
  rejects({ TTL_SECONDS: '60' }, /ttl-seconds needs token-mode: exchange/);
  rejects({ TOKEN_MODE: 'jwt' }, /unknown token-mode/);
  for (const EXPORT of ['yes', 'token_only', 'tokenonly', 'TOKEN-ONLY', 'token-only ', 'only']) rejects({ EXPORT }, /export must be/);
  const exchange = (inputs, message) => rejects({ TOKEN_MODE: 'exchange', ...inputs }, message);
  exchange({ SCOPES: 'packages:read"]' }, /has a character outside/);
  for (const SCOPES of ['packages', 'packages:', ':read', '::', 'a:b:c']) exchange({ SCOPES }, /must look like resource:action/);
  for (const SCOPES of [' ', ',', ' , \n']) exchange({ SCOPES }, /scopes names no scope/);
  for (const TTL_SECONDS of ['1h', '0', '0600', '-1', '1.5']) exchange({ TTL_SECONDS }, /no leading zero/);
});
test('request: refuses a token the registry does not take, before it is minted', () => {
  assert.throws(() => request({ ECOSYSTEM: 'huggingface' }), /huggingface needs token-mode: exchange/);
  request({ ECOSYSTEM: 'huggingface', TOKEN_MODE: 'exchange' });
  request({ ECOSYSTEM: 'npm' });
  for (const TOKEN_MODE of ['direct', 'exchange']) {
    assert.throws(() => request({ ECOSYSTEM: 'packagist', TOKEN_MODE, EXPORT: 'false' }), /use an Artify API key/);
  }
  const [before] = read('action.yml').split(/\n {4}- id: token\n/);
  assert.match(before, /\n {8}ECOSYSTEM: \$\{\{ inputs\.ecosystem \}\}\n/);
});

// The registry verifies CI tokens against this one audience (GITHUB_OIDC_AUDIENCE
// in artify's registry-core, which pins the same literal in its own test). The
// repositories cannot read each other in CI, so a change here needs both.
test('the action requests the audience the registry accepts', () => {
  assert.match(read('action.yml').match(/\n {2}audience:\n[\s\S]*?\n {4}default: .*/)[0], /default: 'https:\/\/artify\.monster'$/);
});
