#!/usr/bin/env bash
#
# Tests request.sh and configure.sh: runs each with fixed inputs in a throwaway
# HOME/GITHUB_ENV and checks the exchange body request.sh builds and the client
# configuration configure.sh writes. Run: just test (or bash test.sh)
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

# Octal permissions (portable across GNU coreutils and macOS BSD stat).
file_mode() {
  stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
}

check() {
  local name="$1"; shift
  if "$@"; then pass=$((pass + 1)); echo "ok   $name"; else fail=$((fail + 1)); echo "FAIL $name"; fi
}

t_npm_subdomain_scoped() {
  run 0 ECOSYSTEM=npm REGISTRY_URL=https://npm.artify.monster NPM_SCOPE=@acme &&
    expect_file "$sandbox/.npmrc" "@acme:registry=https://npm.artify.monster/
//npm.artify.monster/:_authToken=tok123" &&
    [ "$(file_mode "$sandbox/.npmrc")" = 600 ]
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
    expect_file "$sandbox/.cargo/credentials.toml" '[registries.artify]
token = "tok123"' &&
    [ "$(file_mode "$sandbox/.cargo/credentials.toml")" = 600 ] &&
    expect_file "$sandbox/github_env" "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS=cargo:token" &&
    ! grep -q '^CARGO_REGISTRIES_' "$sandbox/github_env"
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
# A rejected input must fail before configure.sh exports anything: no token line
# (or any line) reaches $GITHUB_ENV for later steps.
exported_nothing() { [ ! -s "$sandbox/github_env" ]; }

t_rejects_unknown_ecosystem() {
  run 1 ECOSYSTEM=gradle REGISTRY_URL=https://npm.artify.monster && grep -q "unknown ecosystem" "$sandbox/stderr" && exported_nothing
}
t_rejects_unknown_layout() {
  run 1 ECOSYSTEM=npm REGISTRY_URL=https://npm.artify.monster LAYOUT=flat && grep -q "unknown layout" "$sandbox/stderr" &&
    [ ! -s "$sandbox/.npmrc" ] && exported_nothing
}
t_rejects_url_without_scheme() {
  run 1 ECOSYSTEM=npm REGISTRY_URL=npm.artify.monster && grep -q "must start with https://" "$sandbox/stderr" && exported_nothing
}
t_rejects_malformed_scope() {
  run 1 ECOSYSTEM=npm REGISTRY_URL=https://npm.artify.monster NPM_SCOPE=acme && grep -q "scope must look like" "$sandbox/stderr" && exported_nothing
}

t_configure_error_cannot_inject_a_workflow_command() {
  run 1 ECOSYSTEM=npm "REGISTRY_URL=npm.artify.monster
::add-mask::pwn%" &&
    [ "$(wc -l < "$sandbox/stderr")" -eq 1 ] && grep -q '%0A::add-mask::pwn%25' "$sandbox/stderr" && exported_nothing
}

t_cargo_registry_name_sets_config_and_credentials_tables() {
  run 0 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster CARGO_REGISTRY_NAME=artify-default &&
    expect_file "$sandbox/.cargo/config.toml" '[registries.artify-default]
index = "sparse+https://cargo.artify.monster/"' &&
    expect_file "$sandbox/.cargo/credentials.toml" '[registries.artify-default]
token = "tok123"' &&
    ! grep -q '^CARGO_REGISTRIES_' "$sandbox/github_env"
}
t_cargo_respects_custom_cargo_home() {
  local custom
  sandbox="$(mktemp -d)"
  custom="$sandbox/custom-cargo"
  : > "$sandbox/github_env"
  env -i PATH="$PATH" HOME="$sandbox" CARGO_HOME="$custom" GITHUB_ENV="$sandbox/github_env" \
    ARTIFY_TOKEN=tok123 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster CARGO_REGISTRY_NAME=captain \
    bash "$here/configure.sh" > "$sandbox/stdout" 2> "$sandbox/stderr" &&
    [ ! -e "$sandbox/.cargo" ] &&
    expect_file "$custom/config.toml" '[registries.captain]
index = "sparse+https://cargo.artify.monster/"' &&
    expect_file "$custom/credentials.toml" '[registries.captain]
token = "tok123"' &&
    [ "$(file_mode "$custom/credentials.toml")" = 600 ]
}
t_cargo_credentials_update_is_idempotent_and_preserves_other_registries() {
  sandbox="$(mktemp -d)"
  mkdir -p "$sandbox/.cargo"
  cat > "$sandbox/.cargo/credentials.toml" <<'EOF'
# [registries.captain]
[registries.other]
token = "other-tok"

  [registries.captain]  # old token
token = "stale-tok"

[registries.captain-staging]
token = "staging-tok"
EOF
  chmod 644 "$sandbox/.cargo/credentials.toml"
  : > "$sandbox/github_env"
  env -i PATH="$PATH" HOME="$sandbox" GITHUB_ENV="$sandbox/github_env" \
    ARTIFY_TOKEN=fresh-tok ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster \
    CARGO_REGISTRY_NAME=captain EXPORT=token-only \
    bash "$here/configure.sh" > "$sandbox/stdout" 2> "$sandbox/stderr" &&
    [ "$(file_mode "$sandbox/.cargo/credentials.toml")" = 600 ] &&
    expect_file "$sandbox/.cargo/credentials.toml" '# [registries.captain]
[registries.other]
token = "other-tok"

[registries.captain-staging]
token = "staging-tok"
[registries.captain]
token = "fresh-tok"'
}
t_cargo_credentials_replaces_quoted_and_spaced_toml_headers() {
  local hdr
  for hdr in '[registries."captain"]' "[registries.'captain']" '[ registries . captain ]' '["registries"."captain"]'; do
    sandbox="$(mktemp -d)"
    mkdir -p "$sandbox/.cargo"
    printf '%s\ntoken = "stale-tok"\n' "$hdr" > "$sandbox/.cargo/credentials.toml"
    : > "$sandbox/github_env"
    env -i PATH="$PATH" HOME="$sandbox" GITHUB_ENV="$sandbox/github_env" \
      ARTIFY_TOKEN=fresh-tok ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster \
      CARGO_REGISTRY_NAME=captain EXPORT=token-only \
      bash "$here/configure.sh" > "$sandbox/stdout" 2> "$sandbox/stderr" &&
      expect_file "$sandbox/.cargo/credentials.toml" '[registries.captain]
token = "fresh-tok"' || return 1
  done
}
t_cargo_credentials_updates_legacy_credentials_file_when_present() {
  sandbox="$(mktemp -d)"
  mkdir -p "$sandbox/.cargo"
  cat > "$sandbox/.cargo/credentials" <<'EOF'
[registries.other]
token = "other-tok"
[registries.captain]
token = "stale-tok"
EOF
  : > "$sandbox/github_env"
  env -i PATH="$PATH" HOME="$sandbox" GITHUB_ENV="$sandbox/github_env" \
    ARTIFY_TOKEN=fresh-tok ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster \
    CARGO_REGISTRY_NAME=captain EXPORT=token-only \
    bash "$here/configure.sh" > "$sandbox/stdout" 2> "$sandbox/stderr" &&
    [ ! -e "$sandbox/.cargo/credentials.toml" ] &&
    [ "$(file_mode "$sandbox/.cargo/credentials")" = 600 ] &&
    expect_file "$sandbox/.cargo/credentials" '[registries.other]
token = "other-tok"
[registries.captain]
token = "fresh-tok"'
}
t_cargo_credentials_escapes_toml_metacharacters() {
  run 0 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster EXPORT=token-only 'ARTIFY_TOKEN=tok"with\chars' &&
    expect_file "$sandbox/.cargo/credentials.toml" '[registries.artify]
token = "tok\"with\\chars"'
}
# export: token-only -- writes credentials without touching config.toml or exporting ARTIFY_TOKEN.
t_token_only_cargo_writes_credentials_without_config_or_token_env() {
  run 0 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster/t/captain CARGO_REGISTRY_NAME=captain EXPORT=token-only &&
    [ ! -e "$sandbox/.cargo/config.toml" ] &&
    expect_file "$sandbox/.cargo/credentials.toml" '[registries.captain]
token = "tok123"' &&
    [ "$(file_mode "$sandbox/.cargo/credentials.toml")" = 600 ] &&
    expect_file "$sandbox/github_env" "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS=cargo:token" &&
    ! grep -q '^CARGO_REGISTRIES_' "$sandbox/github_env"
}
# Without the credential provider cargo never sends the token, so token-only
# keeps it: it is a static environment variable, not client config.
t_token_only_cargo_still_sets_the_credential_provider() {
  run 0 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster EXPORT=token-only &&
    grep -qx 'CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS=cargo:token' "$sandbox/github_env"
}
t_token_only_cargo_still_validates_the_registry_name() {
  run 1 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster 'CARGO_REGISTRY_NAME=Captain]' EXPORT=token-only &&
    grep -q "cargo-registry-name must match" "$sandbox/stderr" &&
    [ ! -e "$sandbox/.cargo/credentials.toml" ] && exported_nothing
}
# pypi and maven put everything in the environment already, so configure.sh
# writes the same variables under token-only. The generic ARTIFY_TOKEN is still
# withheld, but action.yml appends that one, so it is out of this script's
# reach and not asserted here.
t_token_only_pypi_writes_the_same_twine_variables() {
  run 0 ECOSYSTEM=pypi REGISTRY_URL=https://pypi.artify.monster EXPORT=token-only &&
    expect_file "$sandbox/github_env" "TWINE_USERNAME=__token__
TWINE_PASSWORD=tok123
TWINE_REPOSITORY_URL=https://pypi.artify.monster/legacy/"
}
t_token_only_maven_writes_the_same_placeholders() {
  run 0 ECOSYSTEM=maven REGISTRY_URL=https://maven.artify.monster EXPORT=token-only &&
    expect_file "$sandbox/github_env" "ARTIFY_MAVEN_URL=https://maven.artify.monster/
ARTIFY_MAVEN_TOKEN=tok123"
}
# Where the credential lives inside the client config file, a CLI login, or
# ARTIFY_TOKEN itself, token-only is refused rather than quietly doing nothing.
t_token_only_is_refused_when_credential_cannot_bypass_client_config() {
  run 1 ECOSYSTEM=npm REGISTRY_URL=https://npm.artify.monster EXPORT=token-only &&
    grep -q "not available for npm" "$sandbox/stderr" && [ ! -e "$sandbox/.npmrc" ] && exported_nothing &&
  run 1 ECOSYSTEM=docker REGISTRY_URL=https://docker.artify.monster EXPORT=token-only &&
    grep -q "not available for docker" "$sandbox/stderr" && exported_nothing &&
  run 1 ECOSYSTEM=generic REGISTRY_URL=https://generic.artify.monster EXPORT=token-only &&
    grep -q "not available for generic" "$sandbox/stderr" && exported_nothing
}
# `false` means the action skips the step entirely, so configure.sh never sees
# it; a caller passing it here is confused and is told so.
t_configure_rejects_an_export_it_should_never_be_given() {
  run 1 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster EXPORT=false &&
    grep -q "export must be" "$sandbox/stderr" && exported_nothing &&
  run 1 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster EXPORT=yes && exported_nothing
}

t_rejects_malformed_cargo_registry_name() {
  run 1 ECOSYSTEM=cargo REGISTRY_URL=https://cargo.artify.monster 'CARGO_REGISTRY_NAME=Artify]' &&
    grep -q "cargo-registry-name must match" "$sandbox/stderr" &&
    [ ! -e "$sandbox/.cargo/config.toml" ] && [ ! -e "$sandbox/.cargo/credentials.toml" ] &&
    exported_nothing
}

# request.sh: input validation and the exchange body.
# request <expected-exit> VAR=value... ; leaves stdout/stderr in $sandbox
request() {
  local expected="$1"; shift
  sandbox="$(mktemp -d)"
  local code=0
  env -i PATH="$PATH" "$@" bash "$here/request.sh" > "$sandbox/stdout" 2> "$sandbox/stderr" || code=$?
  if [ "$code" != "$expected" ]; then
    echo "  exit $code, expected $expected; stderr: $(cat "$sandbox/stderr")"
    return 1
  fi
}

t_request_direct_sends_no_body() {
  request 0 && expect_file "$sandbox/stdout" 'export=true
body='
}
t_request_exchange_without_narrowing_sends_an_empty_object() {
  request 0 TOKEN_MODE=exchange && expect_file "$sandbox/stdout" 'export=true
body={}'
}
t_request_exchange_narrows_to_the_requested_scope() {
  request 0 TOKEN_MODE=exchange SCOPES=packages:read && expect_file "$sandbox/stdout" 'export=true
body={"scopes":["packages:read"]}'
}
t_request_exchange_takes_commas_spaces_and_a_ttl() {
  request 0 TOKEN_MODE=exchange 'SCOPES= packages:read, packages:write ' TTL_SECONDS=600 &&
    expect_file "$sandbox/stdout" 'export=true
body={"scopes":["packages:read","packages:write"],"ttl_seconds":600}'
}
t_request_rejects_scopes_in_direct_mode() {
  request 1 SCOPES=packages:read && grep -q "scopes needs token-mode: exchange" "$sandbox/stderr"
}
t_request_rejects_a_ttl_in_direct_mode() {
  request 1 TTL_SECONDS=60 && grep -q "ttl-seconds needs token-mode: exchange" "$sandbox/stderr"
}
t_request_rejects_a_scope_that_could_break_the_json() {
  request 1 TOKEN_MODE=exchange 'SCOPES=packages:read"]' && grep -q "has a character outside" "$sandbox/stderr"
}
t_request_rejects_a_scope_without_an_action() {
  request 1 TOKEN_MODE=exchange SCOPES=packages && grep -q "must look like resource:action" "$sandbox/stderr"
}
t_request_never_globs_a_scope_against_the_working_directory() {
  local cwd; cwd="$(mktemp -d)" && touch "$cwd/x:y" &&
    sandbox="$(mktemp -d)" &&
    (cd "$cwd" && env -i PATH="$PATH" TOKEN_MODE=exchange 'SCOPES=*:*' bash "$here/request.sh") > "$sandbox/stdout" &&
    grep -qx 'body={"scopes":\["\*:\*"\]}' "$sandbox/stdout"
}
t_request_keeps_every_line_of_a_multiline_scopes_block() {
  request 0 TOKEN_MODE=exchange "SCOPES=packages:read
packages:write, *:read" &&
    grep -qx 'body={"scopes":\["packages:read","packages:write","\*:read"\]}' "$sandbox/stdout"
}
# An input echoed in an error must not start a second workflow command.
t_request_error_cannot_inject_a_workflow_command() {
  local v
  for v in "EXPORT=false
::add-mask::pwn" "TOKEN_MODE=direct
::add-mask::pwn" "TTL_SECONDS=5
::add-mask::pwn"; do
    request 1 TOKEN_MODE=exchange "$v" || return 1
    [ "$(wc -l < "$sandbox/stderr")" -eq 1 ] && grep -q '%0A::add-mask::pwn' "$sandbox/stderr" || return 1
  done
}
t_request_rejects_scopes_that_name_no_scope() {
  local v
  for v in " " ",," " , 
"; do
    request 1 TOKEN_MODE=exchange "SCOPES=$v" && grep -q "scopes names no scope" "$sandbox/stderr" || return 1
  done
}
t_request_ttl_error_names_the_leading_zero_rule() {
  request 1 TOKEN_MODE=exchange TTL_SECONDS=0600 && grep -q "no leading zero" "$sandbox/stderr"
}
t_request_skips_empty_items_between_separators() {
  request 0 TOKEN_MODE=exchange 'SCOPES=packages:read,,packages:write' &&
    grep -qx 'body={"scopes":\["packages:read","packages:write"\]}' "$sandbox/stdout"
}
t_request_rejects_a_scope_with_an_empty_side() {
  request 1 TOKEN_MODE=exchange SCOPES=packages: && grep -q "must look like resource:action" "$sandbox/stderr" &&
    request 1 TOKEN_MODE=exchange SCOPES=:read && request 1 TOKEN_MODE=exchange SCOPES=:: &&
    request 1 TOKEN_MODE=exchange SCOPES=a:b:c
}
t_request_normalizes_an_empty_export_to_true_and_passes_false_through() {
  request 0 EXPORT= && grep -qx 'export=true' "$sandbox/stdout" &&
    request 0 TOKEN_MODE=exchange EXPORT=false && grep -qx 'export=false' "$sandbox/stdout"
}
t_request_rejects_a_non_numeric_or_zero_ttl() {
  request 1 TOKEN_MODE=exchange TTL_SECONDS=1h && request 1 TOKEN_MODE=exchange TTL_SECONDS=0
}
t_request_rejects_an_unknown_token_mode() {
  request 1 TOKEN_MODE=jwt && grep -q "unknown token-mode" "$sandbox/stderr"
}
t_request_rejects_an_export_that_is_not_a_boolean() {
  request 1 EXPORT=yes && grep -q "export must be" "$sandbox/stderr"
}
t_request_passes_token_only_through() {
  request 0 EXPORT=token-only && grep -qx 'export=token-only' "$sandbox/stdout" &&
    request 0 TOKEN_MODE=exchange EXPORT=token-only SCOPES=packages:read &&
    expect_file "$sandbox/stdout" 'export=token-only
body={"scopes":["packages:read"]}'
}
# A near miss must not be taken for the real thing.
t_request_rejects_lookalikes_of_token_only() {
  local v
  for v in token_only tokenonly TOKEN-ONLY 'token-only ' only; do
    request 1 "EXPORT=$v" && grep -q "export must be" "$sandbox/stderr" || return 1
  done
}

# The registry verifies CI tokens against this one audience (GITHUB_OIDC_AUDIENCE
# in artify's registry-core, which pins the same literal in its own test). The
# repositories cannot read each other in CI, so a change here needs both.
t_action_requests_the_audience_the_registry_accepts() {
  awk '/^  audience:/{a=1} a && /^    default:/{print; exit}' "$here/action.yml" \
    | grep -qx "    default: 'https://artify.monster'"
}

# exchange.js (the OIDC exchange and its rate-limit retry) is JavaScript, so its
# cases live in exchange.test.js; a failure there fails this suite.
t_exchange_retries_rate_limits_and_nothing_else() {
  node "$here/exchange.test.js" >"$sandbox/exchange.out" 2>&1 || { cat "$sandbox/exchange.out" >&2; return 1; }
}

# The attest action (attest/): its cases live in attest.test.js.
t_attest_plans_generates_and_attaches() {
  local out; out="$(node "$here/attest.test.js" 2>&1)" || { echo "$out" >&2; return 1; }
}

for t in $(declare -F | awk '{print $3}' | grep '^t_'); do check "${t#t_}" "$t"; done
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
