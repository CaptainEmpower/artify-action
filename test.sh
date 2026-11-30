#!/usr/bin/env bash
#
# Tests configure.sh: runs it with fixed inputs in a throwaway HOME/GITHUB_ENV and
# checks the client configuration it writes. Run: bash .github/actions/artify-setup/test.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
pass=0
fail=0

# run <expected-exit> VAR=value... ; leaves outputs in $sandbox
run() {
  local expected="$1"; shift
  sandbox="$(mktemp -d)"
  : > "$sandbox/github_env"
  local code=0
  env -i PATH="$PATH" HOME="$sandbox" GITHUB_ENV="$sandbox/github_env" ARTIFY_TOKEN=tok123 "$@" \
    bash "$here/configure.sh" > "$sandbox/stdout" 2> "$sandbox/stderr" || code=$?
  if [ "$code" != "$expected" ]; then
    echo "  exit $code, expected $expected; stderr: $(cat "$sandbox/stderr")"
    return 1
  fi
}

# expect_file <file> <exact expected content>
expect_file() {
  local actual
  actual="$(cat "$1" 2>/dev/null || true)"
  if [ "$actual" != "$2" ]; then
    printf '  %s\n  --- expected\n%s\n  --- actual\n%s\n' "$1" "$2" "$actual"
    return 1
  fi
}

check() {
  local name="$1"; shift
  if "$@"; then pass=$((pass + 1)); echo "ok   $name"; else fail=$((fail + 1)); echo "FAIL $name"; fi
}

t_npm_subdomain_scoped() {
  run 0 ECOSYSTEM=npm REGISTRY_URL=https://npm.artify.monster NPM_SCOPE=@acme &&
    expect_file "$sandbox/.npmrc" "@acme:registry=https://npm.artify.monster/
//npm.artify.monster/:_authToken=tok123" &&
    [ "$(stat -c %a "$sandbox/.npmrc")" = 600 ]
}
t_npm_subdomain_trailing_slash_unscoped() {
  run 0 ECOSYSTEM=npm REGISTRY_URL=https://npm.artify.monster/ &&
    expect_file "$sandbox/.npmrc" "registry=https://npm.artify.monster/
//npm.artify.monster/:_authToken=tok123"
}
t_npm_default_layout_is_subdomain() {
  run 0 ECOSYSTEM=npm REGISTRY_URL=https://npm.artify.monster LAYOUT= &&
    ! grep -q '/npm/' "$sandbox/.npmrc"
}
t_npm_path_prefix_keeps_the_base_path_in_the_auth_key() {
  run 0 ECOSYSTEM=npm REGISTRY_URL=https://api.example/t/acme LAYOUT=path-prefix NPM_SCOPE=@acme &&
    expect_file "$sandbox/.npmrc" "@acme:registry=https://api.example/t/acme/npm/
//api.example/t/acme/npm/:_authToken=tok123"
}
t_pypi_subdomain() {
  run 0 ECOSYSTEM=pypi REGISTRY_URL=https://pypi.artify.monster &&
    expect_file "$sandbox/github_env" "TWINE_USERNAME=__token__
TWINE_PASSWORD=tok123
TWINE_REPOSITORY_URL=https://pypi.artify.monster/legacy/"
}
t_pypi_path_prefix() {
  run 0 ECOSYSTEM=pypi REGISTRY_URL=https://api.example/t/acme LAYOUT=path-prefix &&
    grep -qx 'TWINE_REPOSITORY_URL=https://api.example/t/acme/pypi/legacy/' "$sandbox/github_env"
}
t_cargo_subdomain() {
  run 0 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster &&
    expect_file "$sandbox/.cargo/config.toml" '[registries.artify]
index = "sparse+https://cargo.artify.monster/"' &&
    expect_file "$sandbox/github_env" "CARGO_REGISTRIES_ARTIFY_TOKEN=tok123
CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS=cargo:token"
}
t_cargo_path_prefix() {
  run 0 ECOSYSTEM=cargo REGISTRY_URL=https://api.example/t/acme LAYOUT=path-prefix &&
    grep -qx 'index = "sparse+https://api.example/t/acme/cargo/"' "$sandbox/.cargo/config.toml"
}
t_maven_subdomain() {
  run 0 ECOSYSTEM=maven REGISTRY_URL=https://maven.artify.monster &&
    expect_file "$sandbox/github_env" "ARTIFY_MAVEN_URL=https://maven.artify.monster/
ARTIFY_MAVEN_TOKEN=tok123"
}
t_generic() {
  run 0 ECOSYSTEM=generic REGISTRY_URL=https://generic.artify.monster/ &&
    expect_file "$sandbox/github_env" "ARTIFY_REGISTRY_URL=https://generic.artify.monster"
}
t_rejects_unknown_ecosystem() {
  run 1 ECOSYSTEM=gradle REGISTRY_URL=https://npm.artify.monster && grep -q "unknown ecosystem" "$sandbox/stderr"
}
t_rejects_unknown_layout() {
  run 1 ECOSYSTEM=npm REGISTRY_URL=https://npm.artify.monster LAYOUT=flat && grep -q "unknown layout" "$sandbox/stderr" &&
    [ ! -s "$sandbox/.npmrc" ]
}
t_rejects_url_without_scheme() {
  run 1 ECOSYSTEM=npm REGISTRY_URL=npm.artify.monster && grep -q "must start with https://" "$sandbox/stderr"
}
t_rejects_malformed_scope() {
  run 1 ECOSYSTEM=npm REGISTRY_URL=https://npm.artify.monster NPM_SCOPE=acme && grep -q "scope must look like" "$sandbox/stderr"
}

for t in $(declare -F | awk '{print $3}' | grep '^t_'); do check "${t#t_}" "$t"; done
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
