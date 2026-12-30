// Checks what test.yml's `platforms` job got from the root action, on whichever
// platform it runs. Prints no credential. Usage: check-platform.mjs token-only | all
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const windows = process.platform === 'win32';
const home = os.homedir();
const holds = (name, pattern) => {
  const file = path.join(home, name);
  assert.ok(pattern.test(fs.readFileSync(file, 'utf8')), `${file} does not have the expected entry`);
  if (!windows) assert.equal(fs.statSync(file).mode & 0o777, 0o600, `mode of ${file}`);
};
const jwt = '[\\w-]+\\.[\\w-]+\\.[\\w-]+';

assert.equal(process.env.REFUSED, 'failure');
if (process.argv[2] === 'token-only') {
  assert.equal(process.env.ARTIFY_TOKEN, undefined, 'ARTIFY_TOKEN is exported');
  assert.equal(process.env.ARTIFY_MAVEN_URL, 'https://api.example.invalid/t/acme/maven/');
  assert.ok(new RegExp(`^${jwt}$`).test(process.env.ARTIFY_MAVEN_TOKEN), 'ARTIFY_MAVEN_TOKEN is not a JWT');
  const cargo = process.env.CARGO_HOME ? path.relative(home, process.env.CARGO_HOME) : '.cargo';
  holds(path.join(cargo, 'credentials.toml'), new RegExp(`^\\[registries\\.captain\\]\ntoken = "${jwt}"$`, 'm'));
  assert.equal(process.env.CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS, 'cargo:token');
  console.log(`token-only is right on ${process.platform}`);
  process.exit();
}
assert.ok(new RegExp(`^${jwt}$`).test(process.env.ARTIFY_TOKEN), 'ARTIFY_TOKEN is not a JWT');
holds('.npmrc', new RegExp(`^@acme:registry=https://npm\\.example\\.invalid/\n//npm\\.example\\.invalid/:_authToken=${jwt}$`, 'm'));
holds('.netrc', new RegExp(`^machine go\\.example\\.invalid login token password ${jwt}$`, 'm'));
assert.equal(process.env.NETRC, windows ? path.join(home, '.netrc') : undefined);
assert.equal(process.env.GOPROXY, 'https://go.example.invalid/acme,https://proxy.golang.org,direct');
if (process.env.NUGET === 'true') {
  // Names of variables have no case on Windows.
  const name = Object.keys(process.env).find((key) => /^nugetpackagesourcecredentials_artify$/i.test(key));
  assert.ok(name?.endsWith('_artify') && process.env[name] === `Username=token;Password=${process.env.ARTIFY_TOKEN};ValidAuthenticationTypes=Basic`, 'no NuGet credential');
}
const composer = JSON.parse(process.env.COMPOSER_AUTH)['http-basic']['packagist.example.invalid'];
assert.ok(composer.username === 'token' && new RegExp(`^${jwt}$`).test(composer.password), 'no Composer credential');
// The step that request.mjs refuses, before a token is minted.
assert.equal(process.env.HF_TOKEN, undefined, 'HF_TOKEN is exported');
console.log(`configured on ${process.platform}`);
