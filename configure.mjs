// Configures a registry client for artify-setup. action.yml calls it after the
// token is minted; artify-setup.test.mjs runs it with fixed inputs.
//
// Where a client names its registries, this one is called `artify`: the server
// (ansible), remote (conan), repository (helm) or source (nuget).
//
// Layouts:
//   subdomain    One host per ecosystem, the registry at its root. This is how
//                artify.monster is deployed: https://npm.artify.monster,
//                https://cargo.artify.monster, https://pypi.artify.monster,
//                https://maven.artify.monster.
//   path-prefix  One base URL with /<ecosystem>/ (/npm/, /pypi/, ...) under it, as
//                tenant-scoped routes (/t/<tenant>/<ecosystem>/*) lay them out.
//                Pass the base, e.g. https://api.example/t/acme.
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { InputError } from './request.mjs';

const fail = (message) => {
  throw new InputError(message);
};

// ---------------------------------------------------------------- files

// The files here may hold the caller's own lines in any encoding, so they are
// read and written byte for byte, one character per byte, and only ASCII white
// space counts as white space. `bytes` is for text of ours.
function readIfPresent(file) {
  if (!fs.existsSync(file)) return '';
  // NETRC=/dev/null, say, which writePrivate would replace.
  if (!fs.statSync(file).isFile()) fail(`${file} is not a regular file, so no credential can go there`);
  return fs.readFileSync(file, 'latin1');
}
const bytes = (text) => Buffer.from(text).toString('latin1');
const lines = (text) => text.replace(/\n$/, '').split('\n'); // a \r stays on its line
const endLine = (text) => text.replace(/([^\n])$/, '$1\n');

/**
 * Replace a credentials file, mode 0600, without a moment at which it is
 * readable by others or half written. A symbolic link is written through, so the
 * file it points to stays the one in use, and so is a file that is mounted on its
 * own or in a directory we cannot write, which cannot be replaced.
 */
function writePrivate(file, text) {
  const inPlace = () => {
    if (fs.existsSync(file)) fs.chmodSync(file, 0o600);
    fs.writeFileSync(file, text, { encoding: 'latin1', mode: 0o600 });
  };
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  if (fs.lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink()) return inPlace();
  const temporary = `${file}.${randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(temporary, text, { encoding: 'latin1', mode: 0o600, flag: 'wx' });
    fs.renameSync(temporary, file);
  } catch (error) {
    fs.rmSync(temporary, { force: true });
    if (!fs.existsSync(file) || !['EBUSY', 'EACCES', 'EPERM', 'EROFS'].includes(error.code)) throw error;
    inPlace();
  }
}

/**
 * A netrc file's text without the entries for `machines`, whatever lines they
 * are spread over. Comments and macros are kept.
 */
export function netrcWithout(text, machines) {
  const kept = [];
  let macro = false; // inside a macdef, which ends at a blank line
  let expected = ''; // the keyword whose value comes next
  let skip = false; // inside an entry for one of `machines`
  let held = ''; // a `machine` keyword whose name is not read yet
  for (const line of lines(text)) {
    if (macro) {
      kept.push(line);
      macro = line !== '' && line !== '\r'; // other white space does not end one for Python
      continue;
    }
    let out = '';
    let dropped = false;
    let end = line.match(/[ \t\v\f\r]*$/)[0];
    for (const match of line.matchAll(/([ \t\v\f\r]*)([^ \t\v\f\r]+)/g)) {
      const [both, , word] = match;
      if (expected === 'machine') {
        expected = '';
        skip = machines.includes(word);
        if (skip) dropped = true;
        else out += held + both;
        continue;
      }
      if (expected) {
        expected = '';
      } else if (word.startsWith('#')) {
        out += line.slice(match.index);
        end = '';
        break;
      } else if (word === 'machine') {
        [expected, held, skip, dropped] = [word, both, false, true];
        continue;
      } else if (word === 'default') {
        skip = false;
      } else if (word === 'macdef') {
        [skip, macro] = [false, true];
      } else if (['login', 'password', 'account'].includes(word)) {
        expected = word;
      }
      if (skip) dropped = true;
      else out += both;
    }
    if (expected === 'machine') held += ' ';
    if (out || !dropped) kept.push(out + end);
  }
  if (macro) kept.push(''); // without it Python, and so conda, refuses the file
  return kept.join('\n');
}

/**
 * The text of one of $CARGO_HOME's files without [registries.<name>], in any way
 * TOML can spell that header. Every other table is kept, with the comments above
 * it.
 */
function cargoFileWithout(text, name) {
  if (!text) return '';
  const quoted = (word) => `(?:"${word}"|'${word}'|${word})`;
  const ours = new RegExp(`^\\[\\s*${quoted('registries')}\\s*\\.\\s*${quoted(name)}\\s*\\]$`);
  const kept = [];
  let skip = false;
  let above = []; // comments that may belong to the next table
  let string = ''; // the quotes that end the multi-line string we are in
  for (const line of lines(text)) {
    const trimmed = line.replace(/\s*#.*/, '').trim();
    if (!string && trimmed.startsWith('[')) {
      skip = ours.test(trimmed);
      if (!skip) kept.push(...above);
      above = [];
    }
    if (!skip) kept.push(line);
    else if (trimmed || string) above = [];
    else if (line.trim() || above.length) above.push(line);
    for (const [quotes] of (string ? line : trimmed).matchAll(/"""|'''/g)) {
      if (!string) string = quotes;
      else if (string === quotes) string = '';
    }
  }
  kept.push(...above);
  return kept.length ? `${kept.join('\n')}\n` : '';
}

// ---------------------------------------------------------------- configure

/**
 * Inputs, by name in `env`:
 *   ECOSYSTEM            one of ECOSYSTEMS below
 *   REGISTRY_URL         the registry base URL (see Layouts above)
 *   LAYOUT               subdomain (default) | path-prefix
 *   NPM_SCOPE            optional npm scope, e.g. @acme
 *   CARGO_REGISTRY_NAME  cargo registry name (default artify): the
 *                        [registries.<name>] table in config.toml and
 *                        credentials.toml
 *   GO_PRIVATE           optional patterns of private Go modules, for GONOSUMDB
 *   ARTIFY_TOKEN         the credential to configure
 *   EXPORT               true (default) | token-only. With token-only this writes
 *                        no client config file and runs no CLI login: it only
 *                        delivers the credential where the ecosystem's client
 *                        reads it. Where the credential lives inside the client
 *                        config (npm, helm), is a CLI login (docker) or is
 *                        ARTIFY_TOKEN itself (agent, cocoapods, generic),
 *                        token-only is refused rather than silently doing nothing.
 *   HOME (USERPROFILE on Windows), and optionally CARGO_HOME, NETRC,
 *   NPM_CONFIG_USERCONFIG, COMPOSER_AUTH and what the clients read
 *
 * `setEnv(name, value)` exports a variable to the job's later steps, and
 * `log(line)` prints one. Every input is checked before anything is written.
 */
export function configure(env, { setEnv, log = console.log, platform = process.platform }) {
  for (const name of ['ECOSYSTEM', 'REGISTRY_URL', 'ARTIFY_TOKEN']) {
    if (!env[name]) fail(`${name} is required`);
  }
  const { ECOSYSTEM: ecosystem, REGISTRY_URL: registryUrl, ARTIFY_TOKEN: token } = env;
  const layout = env.LAYOUT || 'subdomain';
  const mode = env.EXPORT || 'true';

  if (!/^https?:\/\//.test(registryUrl)) fail(`registry-url must start with https:// (got '${registryUrl}')`);
  // It ends up in environment files and in files whose fields a space separates.
  if (/\s/.test(registryUrl)) fail(`registry-url contains white space (got '${registryUrl}')`);
  // The clients write a host in its ASCII form (xn--...), so the entries must too.
  if (/[^\x00-\x7f]/.test(registryUrl)) fail(`registry-url must be ASCII (got '${registryUrl}')`);
  if (/[\r\n]/.test(token)) fail('the token contains a line break');
  // `false` never reaches this function -- the action skips the step -- so it is
  // not accepted here: a caller passing it is confused about what this does.
  if (!['true', 'token-only'].includes(mode)) fail(`export must be 'true' or 'token-only' here (got '${mode}')`);
  if (!['subdomain', 'path-prefix'].includes(layout)) {
    fail(`unknown layout '${layout}' (expected subdomain or path-prefix)`);
  }
  if (!Object.hasOwn(CLIENTS, ecosystem)) {
    fail(`unknown ecosystem '${ecosystem}' (expected ${ECOSYSTEMS.slice(0, -1).join(', ')} or ${ECOSYSTEMS.at(-1)})`);
  }

  const base = registryUrl.replace(/\/$/, '');
  const hostAndPath = base.replace(/^https?:\/\//, '');
  const host = hostAndPath.split('/')[0];
  const tokenOnly = mode === 'token-only';
  // Without a trailing slash; the clients that want one add it.
  const url = layout === 'subdomain' ? base : `${base}/${ecosystem}`;
  // On Windows npm and gem read HOME first (below); go, cargo and Python do not.
  const home = (platform === 'win32' ? env.USERPROFILE : env.HOME) || os.homedir();

  CLIENTS[ecosystem]({
    env, ecosystem, registryUrl, layout, token, tokenOnly, base, hostAndPath, host, url, home, platform, setEnv, log,
    hostname: host.split(':')[0],

    // Refuse, rather than configuring nothing, where the credential cannot be
    // written without touching client config (or is ARTIFY_TOKEN itself).
    noTokenOnly(why) {
      if (tokenOnly) fail(`export: token-only is not available for ${ecosystem}: ${why}`);
    },

    // The registry names the tenant in its path, and answers 404 without it. Only
    // a host's root is certain to be wrong; path-prefix always has a path.
    requireTenantPath(example) {
      if (!/^https?:\/\/[^/]+\/./.test(url)) {
        fail(`registry-url needs the tenant for ${ecosystem}, e.g. ${example} (got '${registryUrl}')`);
      }
    },

    // Runs a client; its arguments never hold the token. Returns its output when
    // `capture` is set, and the output goes to the log otherwise.
    run(command, args, { input = '', capture = false } = {}) {
      const output = capture ? 'pipe' : 'inherit';
      const result = spawnSync(command, args, { env, input, encoding: 'utf8', stdio: ['pipe', output, output] });
      if (result.error?.code === 'ENOENT') {
        fail(`ecosystem ${ecosystem} needs \`${command}\` on the PATH: install it in an earlier step`);
      }
      return { ok: !result.error && result.status === 0, output: `${result.stdout ?? ''}${result.stderr ?? ''}`.trim() || result.error?.message || '' };
    },
  });

  log(tokenOnly
    ? `::notice::Configured ${ecosystem} credentials for ${base} (${layout} layout) using GitHub OIDC; wrote no client config`
    : `::notice::Configured ${ecosystem} client for ${base} (${layout} layout) using GitHub OIDC`);
}

/**
 * Whether go's pattern covers the modules of a go-private pattern: all of them, or
 * with `/*` more at its end all that are deeper. This is
 * go's MatchPrefixPatterns, but the name it is given has wildcards too: only a `*`
 * covers a `*`, and a class covers no wildcard.
 */
function covers(pattern, module) {
  const elements = module.split('/');
  const matches = (glob, element) => {
    const source = glob.replace(/\[[^\]]+\]|[^\w]/g, (part) => {
      if (part === '*') return '.*';
      if (part === '?') return '[^*]';
      if (part.length === 1) return `\\${part}`;
      // go matches nothing with a class like [a-] or [^], which RegExp takes.
      return /^\[\^?([\w.~](-[\w.~])?)+\]$/.test(part) ? `(?![*?])${part}` : '[]';
    });
    try {
      return new RegExp(`^${source}$`).test(element);
    } catch {
      return false; // [b-a]
    }
  };
  // Below the module's own path, `*` is every module there.
  return pattern.replace(/\/$/, '').split('/').every((glob, n) => (n < elements.length ? matches(glob, elements[n]) : glob === '*'));
}

/**
 * What go uses for these two now. Setting GONOSUMDB replaces its default, which is
 * GOPRIVATE, and what `go env -w` stored, so only go knows all of it. Before go is
 * installed there is only the environment.
 */
function goSettings(env) {
  // `local`: a go.mod here that asks for a newer go would have this one download it.
  const go = spawnSync('go', ['env', '-json', 'GONOSUMDB', 'GONOPROXY'], { env: { ...env, GOTOOLCHAIN: 'local' }, encoding: 'utf8' });
  if (!go.error && go.status === 0) return JSON.parse(go.stdout);
  return { GONOSUMDB: env.GONOSUMDB || env.GOPRIVATE, GONOPROXY: env.GONOPROXY || env.GOPRIVATE };
}

/**
 * The credential for the clients that read ~/.netrc, for this host only. Any
 * entry the file has for the host is replaced: go and curl use the first one,
 * conda the last. Go 1.24 and later look for the port as well, the others don't.
 *
 * Clients read one file each and don't agree which when the name is _netrc or the
 * system is Windows. So the entry goes into the file the caller has, never into a
 * second one that would hide it, and NETRC names the file unless every client
 * finds the right one by itself. With both on Windows each client keeps its own.
 */
function writeNetrc({ env, ecosystem, home, host, hostname, token, platform, setEnv }) {
  const go = ecosystem === 'go';
  const usual = path.join(home, '.netrc');
  const other = path.join(home, '_netrc');
  const order = go && platform === 'win32' ? [other, usual] : [usual, other];
  const present = order.filter((candidate) => fs.existsSync(candidate));
  const file = env.NETRC || present[0] || usual;
  const names = go && host !== hostname ? [host, hostname] : [hostname];
  const ours = bytes(names.map((name) => `machine ${name} login token password ${token}\n`).join(''));
  const others = netrcWithout(readIfPresent(file), names);
  writePrivate(file, others ? `${ours}${others}\n` : ours);
  // A NETRC we see may be set for this step alone, and an empty one hides ~/.netrc
  // from Python.
  const found = present.length === 2 || (file === usual && platform !== 'win32');
  if (env.NETRC !== undefined || !found) setEnv('NETRC', file);
}

const NEEDS_ARTIFY_TOKEN = 'requests to it carry ARTIFY_TOKEN, which token-only does not export; use export: false and read the `token` output';

/** One entry per ecosystem: how its client gets the registry and the credential. */
const CLIENTS = {
  // Plain HTTP with a Bearer token, like generic: agent-service has no client of
  // its own.
  agent({ noTokenOnly, setEnv, url }) {
    noTokenOnly(NEEDS_ARTIFY_TOKEN);
    setEnv('ARTIFY_AGENT_URL', url);
  },

  // All environment, so token-only writes the same. The list names artify alone
  // on purpose: with a second server, ansible-galaxy installs the highest version
  // found on either, so a public collection could replace a private one of the
  // same name.
  ansible({ requireTenantPath, setEnv, url, token }) {
    requireTenantPath('https://ansible.artify.monster/t/acme');
    setEnv('ANSIBLE_GALAXY_SERVER_LIST', 'artify');
    setEnv('ANSIBLE_GALAXY_SERVER_ARTIFY_URL', `${url}/`);
    setEnv('ANSIBLE_GALAXY_SERVER_ARTIFY_TOKEN', token);
  },

  cargo({ env, home, tokenOnly, setEnv, url, token }) {
    const name = env.CARGO_REGISTRY_NAME || 'artify';
    if (!/^[a-z][a-z0-9_-]*$/.test(name)) fail(`cargo-registry-name must match [a-z][a-z0-9_-]* (got '${name}')`);
    const cargoHome = env.CARGO_HOME || path.join(home, '.cargo');
    fs.mkdirSync(cargoHome, { recursive: true });
    // With token-only the caller declares [registries.<name>] themselves -- a
    // repository that Dependabot must also resolve has to commit it to
    // .cargo/config.toml, and a second table written here would be a second
    // source of truth for the index URL.
    if (!tokenOnly) {
      // Replaced when it is there: cargo refuses a file with the table twice.
      const config = path.join(cargoHome, 'config.toml');
      const others = cargoFileWithout(readIfPresent(config), name);
      fs.writeFileSync(config, `${others}${bytes(`[registries.${name}]\nindex = "sparse+${url}/"\n`)}`, 'latin1');
    }
    // Write the rotating token to credentials.toml (or legacy `credentials` when
    // present, matching Cargo's lookup order) rather than exporting
    // CARGO_REGISTRIES_<NAME>_TOKEN: Swatinem/rust-cache hashes every CARGO*
    // environment variable's value into its cache key, so a per-run token there
    // makes every run a cache miss. Cargo reads the file natively via
    // `cargo:token`, and a later publish step's step-local
    // CARGO_REGISTRIES_<NAME>_TOKEN env var still takes precedence.
    const legacy = path.join(cargoHome, 'credentials');
    const file = fs.existsSync(legacy) ? legacy : path.join(cargoHome, 'credentials.toml');
    const quoted = token.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
    writePrivate(file, `${cargoFileWithout(readIfPresent(file), name)}[registries.${name}]\ntoken = "${quoted}"\n`);
    // The registry is auth-required (its config.json), and cargo then sends a
    // token only through a configured credential provider. Static string, so it
    // never rotates Swatinem/rust-cache's key, and set by environment so no
    // second [registry] table lands in a config.toml that already has one.
    setEnv('CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS', 'cargo:token');
  },

  // As agent: `pod` cannot read this registry.
  cocoapods({ noTokenOnly, setEnv, url }) {
    noTokenOnly(NEEDS_ARTIFY_TOKEN);
    setEnv('ARTIFY_COCOAPODS_URL', url);
  },

  // Conan logs in by itself with these, for the remote named artify only.
  conan({ tokenOnly, run, setEnv, url, token }) {
    if (!tokenOnly) {
      // First, so a private package wins over one of the same name elsewhere.
      const { ok } = run('conan', ['remote', 'add', 'artify', url, '--index', '0', '--force']);
      if (!ok) fail('conan remote add failed');
    }
    setEnv('CONAN_LOGIN_USERNAME_ARTIFY', 'token');
    setEnv('CONAN_PASSWORD_ARTIFY', token);
  },

  // conda, mamba and micromamba read ~/.netrc, so the channel URL holds no token.
  // Which channels to use, and their order, stays with the caller.
  conda(context) {
    writeNetrc(context);
    context.setEnv('ARTIFY_CONDA_CHANNEL', context.url);
  },

  docker({ noTokenOnly, run, host, token }) {
    noTokenOnly("a docker login writes the credential into docker's client config via CLI login; use export: false and log in yourself from the `token` output");
    const { ok } = run('docker', ['login', host, '-u', 'oidc', '--password-stdin'], { input: token });
    if (!ok) fail('docker login failed');
  },

  generic({ noTokenOnly, setEnv, base }) {
    noTokenOnly('it has no client of its own, so its only credential is ARTIFY_TOKEN, which token-only does not export; use export: false and read the `token` output');
    setEnv('ARTIFY_REGISTRY_URL', base);
  },

  // go takes the credential for a proxy from ~/.netrc.
  go(context) {
    context.requireTenantPath('https://go.artify.monster/acme');
    const { env } = context;
    const patterns = (text) => (text || '').split(/[\s,]+/).filter(Boolean);
    // go ignores one slash at the end.
    const named = patterns(env.GO_PRIVATE).map((pattern) => pattern.replace(/\/$/, ''));
    // go takes a pattern it cannot read, a URL or its own `/...` for one that
    // matches nothing, and then gives the names away. So this refuses what cannot
    // match a module path, but for a few names that no module can have (con, a~1),
    // and the classes ([ab]) that go also knows.
    const canMatch = (pattern) => {
      const elements = pattern.split('/');
      return elements.every((element) => /^[\w.*?~-]+$/.test(element) && !/^\.|\.$/.test(element))
        && /^[a-z\d.*?][a-z\d.*?-]*$/.test(elements[0]) && /[.*?]/.test(elements[0]);
    };
    const wrong = named.find((pattern) => !canMatch(pattern));
    if (wrong !== undefined) fail(`go-private must be module paths like github.com/acme/* (got '${wrong}')`);
    writeNetrc(context);
    // Go's own default list behind it: go asks the next one only after a 404 or
    // 410, so a refused token stops there.
    if (!context.tokenOnly) context.setEnv('GOPROXY', `${context.url},https://proxy.golang.org,direct`);
    if (!named.length) return;
    const now = goSettings(env);
    // Asked for by name, so with token-only too.
    context.setEnv('GONOSUMDB', [...new Set([...patterns(now.GONOSUMDB), ...named])].join(','));
    // go skips the proxy, and so Artify, for what these patterns cover. go splits
    // them at commas alone.
    const skipped = named.filter((module) => (now.GONOPROXY || '').split(',').some((pattern) => covers(pattern, module)));
    if (skipped.length) context.log(`::warning::GOPRIVATE or GONOPROXY covers modules of ${skipped.join(', ')}, so go does not ask Artify for what it covers`);
  },

  helm({ noTokenOnly, run, url, token }) {
    noTokenOnly('helm keeps the credential in repositories.yaml beside the repository; use export: false and run `helm repo add` yourself with the `token` output');
    const args = ['repo', 'add', 'artify', url, '--username', 'token', '--password-stdin', '--force-update'];
    if (!run('helm', args, { input: token }).ok) fail('helm repo add failed');
  },

  // All environment, so token-only writes the same.
  huggingface({ setEnv, url, token }) {
    setEnv('HF_ENDPOINT', url);
    setEnv('HF_TOKEN', token);
  },

  // Consumed by a settings.xml using these env placeholders. Both are environment
  // variables, so token-only writes the same two. It still withholds the generic
  // ARTIFY_TOKEN, which action.yml exports after this and only when export is true.
  maven({ setEnv, url, token }) {
    setEnv('ARTIFY_MAVEN_URL', `${url}/`);
    setEnv('ARTIFY_MAVEN_TOKEN', token);
  },

  npm({ env, home, noTokenOnly, url, token }) {
    noTokenOnly('npm stores the token inside ~/.npmrc alongside registry config; use export: false and write the credential yourself from the `token` output');
    const scope = env.NPM_SCOPE || '';
    if (scope && !/^@./s.test(scope)) fail(`scope must look like @name (got '${scope}')`);
    const registry = `${scope ? `${scope}:` : ''}registry=${url}/`;
    // The file npm reads: actions/setup-node names another one, for example.
    const file = env.NPM_CONFIG_USERCONFIG || env.npm_config_userconfig || path.join(env.HOME || home, '.npmrc');
    writePrivate(file, endLine(readIfPresent(file)) + bytes(`${registry}\n//${url.replace(/^https?:\/\//, '')}/:_authToken=${token}\n`));
  },

  // NuGet reads the credential of the source `artify` from this variable, for
  // restore and push, so it is in no config file and on no command line.
  nuget({ tokenOnly, run, setEnv, url, token }) {
    if (!tokenOnly) {
      const index = `${url}/v3/index.json`;
      const added = run('dotnet', ['nuget', 'add', 'source', index, '--name', 'artify'], { capture: true });
      if (!added.ok) {
        // Usually `artify` is there already. If not, only the first error says why.
        const updated = run('dotnet', ['nuget', 'update', 'source', 'artify', '--source', index], { capture: true });
        if (!updated.ok) fail(`dotnet nuget add source: ${added.output}\ndotnet nuget update source: ${updated.output}`);
      }
      // NuGet ignores the case of a source's name, but not that of the variable.
      const sources = run('dotnet', ['nuget', 'list', 'source'], { capture: true });
      if (!sources.ok) fail(`dotnet nuget list source: ${sources.output}`);
      if (!/^\s*\d+\.\s+artify \[/m.test(sources.output)) {
        fail("a NuGet source is named like 'artify' in other letter case: rename it to artify");
      }
    }
    setEnv('NuGetPackageSourceCredentials_artify', `Username=token;Password=${token};ValidAuthenticationTypes=Basic`);
  },

  // request.mjs refuses this ecosystem until its registry takes these tokens. All
  // environment, so token-only writes the same; composer.json names the
  // repository. COMPOSER_AUTH holds the credentials for every host, so one that is
  // already set (a GitHub token, say) is added to. A bearer token for this host
  // would win over ours, so it is dropped.
  packagist({ env, setEnv, host, token }) {
    const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
    let auth = {};
    if (env.COMPOSER_AUTH) {
      try {
        auth = JSON.parse(env.COMPOSER_AUTH);
      } catch {
        auth = undefined;
      }
      if (!isObject(auth)) fail('COMPOSER_AUTH is already set and is not a JSON object');
    }
    if (isObject(auth.bearer)) delete auth.bearer[host];
    const basic = isObject(auth['http-basic']) ? auth['http-basic'] : {};
    auth['http-basic'] = { ...basic, [host]: { username: 'token', password: token } };
    setEnv('COMPOSER_AUTH', JSON.stringify(auth));
  },

  // twine reads these; the password is the token (username __token__). All three
  // are environment variables, so token-only writes the same three. It still
  // withholds the generic ARTIFY_TOKEN, as for maven.
  pypi({ setEnv, url, token }) {
    setEnv('TWINE_USERNAME', '__token__');
    setEnv('TWINE_PASSWORD', token);
    setEnv('TWINE_REPOSITORY_URL', `${url}/legacy/`);
  },

  // R has no setting for a credential: the caller passes it as a header (see
  // README.md). Both are environment variables, so token-only writes the same.
  rhub({ setEnv, url, token }) {
    setEnv('ARTIFY_RHUB_URL', url);
    setEnv('ARTIFY_RHUB_TOKEN', token);
  },

  // No client config, so token-only writes the same. gem push, yank and owner use
  // RUBYGEMS_HOST and the credentials file; Bundler the variable, whose name is
  // the host (. is __ and - is ___), so a Gemfile names the source without a
  // credential. `gem` sends GEM_HOST_API_KEY to whichever host a push goes to, and
  // a gemspec can name another one (allowed_push_host), so the token is not put
  // there.
  rubygems({ env, home, hostname, setEnv, log, url, token }) {
    // gem reads one file: ~/.gem/credentials, or without it the XDG one. It also
    // looks for the user's gems in ~/.gem when that exists. So neither is created
    // where it would hide what the caller has in the XDG directory.
    const gemHome = env.HOME || home; // on Windows too
    const usual = path.join(gemHome, '.gem', 'credentials');
    const xdg = path.join(env.XDG_DATA_HOME || path.join(gemHome, '.local', 'share'), 'gem', 'credentials');
    const xdgInUse = fs.existsSync(xdg) || (!fs.existsSync(path.dirname(usual)) && fs.existsSync(path.dirname(xdg)));
    const file = !fs.existsSync(usual) && xdgInUse ? xdg : usual;
    const others = lines(readIfPresent(file) || '---').filter((line) => {
      const entry = line.replace(/["']/g, '');
      return !entry.startsWith(`${url}: `) && !entry.startsWith(`${url}/: `);
    });
    writePrivate(file, `${[...others, `${url}: ${token}`].join('\n')}\n`);
    setEnv('RUBYGEMS_HOST', url);
    setEnv(`BUNDLE_${hostname.replaceAll('-', '___').replaceAll('.', '__').toUpperCase()}`, `token:${token}`);
    if (env.GEM_HOST_API_KEY) {
      log('::warning::GEM_HOST_API_KEY is set, and gem uses it instead of the Artify token, for every host');
    }
  },

  // Terraform 1.2 and later and OpenTofu read the credential for a host from a
  // variable named after it (. is _ and - is __), so token-only writes the same.
  terraform({ registryUrl, layout, host, hostAndPath, setEnv, token }) {
    if (host.includes(':')) {
      fail(`terraform reads no credential from the environment for a host with a port (got '${host}')`);
    }
    // They address a registry by its host alone.
    if (layout !== 'subdomain' || hostAndPath !== host) {
      fail(`terraform needs a host of its own, without a path or layout: path-prefix (got '${registryUrl}')`);
    }
    setEnv(`TF_TOKEN_${host.replaceAll('-', '__').replaceAll('.', '_')}`, token);
  },
};

export const ECOSYSTEMS = Object.keys(CLIENTS).sort();
