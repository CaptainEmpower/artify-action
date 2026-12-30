// Checks what test.yml's `platforms` job got from the root action, on whichever
// platform it runs. Prints no credential.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const windows = process.platform === 'win32';
const home = process.env.HOME || os.homedir();
const holds = (name, pattern) => {
  const file = path.join(home, name);
  assert.ok(pattern.test(fs.readFileSync(file, 'utf8')), `${file} does not have the expected entry`);
  if (!windows) assert.equal(fs.statSync(file).mode & 0o777, 0o600, `mode of ${file}`);
};
const jwt = '[\\w-]+\\.[\\w-]+\\.[\\w-]+';

assert.ok(new RegExp(`^${jwt}$`).test(process.env.ARTIFY_TOKEN), 'ARTIFY_TOKEN is not a JWT');
holds('.npmrc', new RegExp(`^@acme:registry=https://npm\\.example\\.invalid/\n//npm\\.example\\.invalid/:_authToken=${jwt}$`, 'm'));
holds(windows ? '_netrc' : '.netrc', new RegExp(`^machine go\\.example\\.invalid login token password ${jwt}$`, 'm'));
assert.equal(process.env.GOPROXY, 'https://go.example.invalid/acme,https://proxy.golang.org,direct');
if (process.env.NUGET === 'true') {
  // Names of variables have no case on Windows.
  const name = Object.keys(process.env).find((key) => /^nugetpackagesourcecredentials_artify$/i.test(key));
  assert.ok(name?.endsWith('_artify') && process.env[name] === `Username=token;Password=${process.env.ARTIFY_TOKEN};ValidAuthenticationTypes=Basic`, 'no NuGet credential');
}
assert.equal(process.env.REFUSED, 'failure');
assert.equal(process.env.COMPOSER_AUTH, undefined);
console.log(`configured on ${process.platform}`);
