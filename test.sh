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
    grep -q "not available for generic" "$sandbox/stderr" && exported_nothing || return 1
  local eco
  for eco in agent cocoapods helm; do
    run 1 "ECOSYSTEM=$eco" "REGISTRY_URL=https://$eco.artify.monster" EXPORT=token-only &&
      grep -q "not available for $eco" "$sandbox/stderr" && exported_nothing || return 1
  done
}

# The other registries. What these write was also checked once against each real
# client (go, tofu, gem, bundle, composer, conan, dotnet, conda, micromamba,
# helm, R, ansible-galaxy, huggingface_hub) and a local copy of each registry;
# the cases below pin that output.

# stub <name>... ; puts commands on a PATH of their own that record their
# arguments and standard input in $stubs/log. STUB_FAIL makes the calls whose
# arguments it matches fail.
stub() {
  local name
  stubs="$(mktemp -d)"
  for name in "$@"; do
    printf '%s\n' '#!/usr/bin/env bash' \
      "echo \"$name \$*\" >> '$stubs/log'" \
      "case \" \$* \" in *--password-stdin*) echo \"stdin \$(cat)\" >> '$stubs/log' ;; esac" \
      '[ "$*" != "nuget list source" ] || printf "  1.  %s [Enabled]\n" nuget.org "${STUB_SOURCE:-artify}"' \
      'if [ -n "${STUB_FAIL:-}" ] && [[ "$*" == $STUB_FAIL ]]; then exit 1; fi' > "$stubs/$name"
    chmod +x "$stubs/$name"
  done
}
# A PATH with the shell's own tools and none of the clients, wherever the
# runner has them.
bare_path() {
  local tool
  stubs="$(mktemp -d)"
  for tool in bash cat awk mktemp mv rm tr; do ln -s "$(command -v "$tool")" "$stubs/$tool"; done
}

t_ansible() {
  run 0 ECOSYSTEM=ansible REGISTRY_URL=https://ansible.artify.monster/t/acme &&
    expect_file "$sandbox/github_env" "ANSIBLE_GALAXY_SERVER_LIST=artify
ANSIBLE_GALAXY_SERVER_ARTIFY_URL=https://ansible.artify.monster/t/acme/
ANSIBLE_GALAXY_SERVER_ARTIFY_TOKEN=tok123"
}
t_ansible_and_go_need_the_tenant_in_the_url() {
  local eco url
  for eco in ansible go; do
    for url in "https://$eco.artify.monster" "https://$eco.artify.monster/"; do
      run 1 "ECOSYSTEM=$eco" "REGISTRY_URL=$url" && grep -q "needs the tenant for $eco" "$sandbox/stderr" &&
        [ ! -e "$sandbox/.netrc" ] && exported_nothing || return 1
    done
  done
}
t_go_puts_artify_before_the_public_proxy_and_the_token_in_netrc() {
  run 0 ECOSYSTEM=go REGISTRY_URL=https://go.artify.monster/acme/ &&
    expect_file "$sandbox/github_env" "GOPROXY=https://go.artify.monster/acme,https://proxy.golang.org,direct" &&
    expect_file "$sandbox/.netrc" "machine go.artify.monster login token password tok123" &&
    [ "$(file_mode "$sandbox/.netrc")" = 600 ]
}
t_token_only_go_writes_the_credential_and_no_proxy() {
  run 0 ECOSYSTEM=go REGISTRY_URL=https://go.artify.monster/acme EXPORT=token-only && exported_nothing &&
    expect_file "$sandbox/.netrc" "machine go.artify.monster login token password tok123"
}
t_conda() {
  run 0 ECOSYSTEM=conda REGISTRY_URL=https://conda.artify.monster/ &&
    expect_file "$sandbox/github_env" "ARTIFY_CONDA_CHANNEL=https://conda.artify.monster" &&
    expect_file "$sandbox/.netrc" "machine conda.artify.monster login token password tok123" &&
    [ "$(file_mode "$sandbox/.netrc")" = 600 ]
}
t_netrc_replaces_our_entry_and_keeps_the_others() {
  local file; file="$(mktemp)"
  printf 'machine github.com login me password x\nmachine conda.artify.monster login token password old\nmachine conda.artify.monster.example login token password y\n' > "$file"
  run 0 ECOSYSTEM=conda REGISTRY_URL=https://conda.artify.monster:8443 "NETRC=$file" && [ ! -e "$sandbox/.netrc" ] &&
    expect_file "$file" "machine conda.artify.monster login token password tok123
machine github.com login me password x
machine conda.artify.monster.example login token password y" && [ "$(file_mode "$file")" = 600 ]
}
# go uses the first entry for a host and conda the last, so none may stay.
t_netrc_replaces_an_entry_in_any_form() {
  local file; file="$(mktemp)"
  printf '%s\n' '# machine conda.artify.monster' 'machine a.example login machine password conda.artify.monster' \
    'machine conda.artify.monster' '  login token' '  password old' '' 'machine b.example login b password b machine' \
    '  conda.artify.monster login x password y macdef init' 'machine conda.artify.monster' '' 'default login d password d' > "$file"
  run 0 ECOSYSTEM=conda REGISTRY_URL=https://conda.artify.monster "NETRC=$file" &&
    expect_file "$file" "machine conda.artify.monster login token password tok123
# machine conda.artify.monster
machine a.example login machine password conda.artify.monster

machine b.example login b password b
 macdef init
machine conda.artify.monster

default login d password d"
}
t_netrc_is_written_through_a_symbolic_link() {
  local dir; dir="$(mktemp -d)" && echo 'machine a.example login a password a' > "$dir/real" && ln -s real "$dir/.netrc" &&
    run 0 ECOSYSTEM=conda REGISTRY_URL=https://conda.artify.monster "HOME=$dir" && [ -L "$dir/.netrc" ] &&
    expect_file "$dir/real" "machine conda.artify.monster login token password tok123
machine a.example login a password a" && [ "$(file_mode "$dir/real")" = 600 ] && [ "$(ls -A "$dir" | wc -l)" -eq 2 ]
}
t_go_with_a_port_writes_both_names_go_may_look_for() {
  local file; file="$(mktemp)"
  local i
  for i in 1 2; do
    run 0 ECOSYSTEM=go REGISTRY_URL=https://go.example:8443/acme "NETRC=$file" || return 1
  done
  expect_file "$file" "machine go.example:8443 login token password tok123
machine go.example login token password tok123"
}
t_huggingface() {
  run 0 ECOSYSTEM=huggingface REGISTRY_URL=https://huggingface.artify.monster/ &&
    expect_file "$sandbox/github_env" "HF_ENDPOINT=https://huggingface.artify.monster
HF_TOKEN=tok123"
}
t_rhub() {
  run 0 ECOSYSTEM=rhub REGISTRY_URL=https://rhub.artify.monster/ &&
    expect_file "$sandbox/github_env" "ARTIFY_RHUB_URL=https://rhub.artify.monster
ARTIFY_RHUB_TOKEN=tok123"
}
t_rubygems_names_the_bundler_variable_after_the_host() {
  run 0 ECOSYSTEM=rubygems REGISTRY_URL=https://ruby-gems.artify.monster:8443/ &&
    expect_file "$sandbox/github_env" "RUBYGEMS_HOST=https://ruby-gems.artify.monster:8443
BUNDLE_RUBY___GEMS__ARTIFY__MONSTER=token:tok123"
}
# Never GEM_HOST_API_KEY: gem sends that to any host a gemspec names.
t_rubygems_binds_the_key_to_the_host() {
  run 0 ECOSYSTEM=rubygems REGISTRY_URL=https://rubygems.artify.monster/ &&
    expect_file "$sandbox/.gem/credentials" "---
https://rubygems.artify.monster: tok123" && [ "$(file_mode "$sandbox/.gem/credentials")" = 600 ] &&
    ! grep -q GEM_HOST_API_KEY "$sandbox/github_env" && ! grep -q '::warning::' "$sandbox/stdout"
}
t_rubygems_keeps_the_other_keys() {
  local home; home="$(mktemp -d)" && mkdir "$home/.gem" &&
    printf -- '---\n:rubygems_api_key: x\n"https://rubygems.artify.monster": old\nhttps://rubygems.artify.monster.example: y\n' > "$home/.gem/credentials"
  run 0 ECOSYSTEM=rubygems REGISTRY_URL=https://rubygems.artify.monster "HOME=$home" GEM_HOST_API_KEY=other &&
    grep -q '::warning::GEM_HOST_API_KEY is set' "$sandbox/stdout" &&
    expect_file "$home/.gem/credentials" "---
:rubygems_api_key: x
https://rubygems.artify.monster.example: y
https://rubygems.artify.monster: tok123"
}
t_terraform_names_the_variable_after_the_host() {
  run 0 ECOSYSTEM=terraform REGISTRY_URL=https://tf-modules.artify.monster/ &&
    expect_file "$sandbox/github_env" "TF_TOKEN_tf__modules_artify_monster=tok123"
}
t_terraform_rejects_a_host_with_a_port() {
  run 1 ECOSYSTEM=terraform REGISTRY_URL=https://terraform.example:8443 && grep -q "with a port" "$sandbox/stderr" && exported_nothing
}
t_terraform_rejects_a_path() {
  run 1 ECOSYSTEM=terraform REGISTRY_URL=https://api.example/t/acme && grep -q "a host of its own" "$sandbox/stderr" && exported_nothing &&
    run 1 ECOSYSTEM=terraform REGISTRY_URL=https://api.example LAYOUT=path-prefix && grep -q "a host of its own" "$sandbox/stderr" && exported_nothing
}
t_packagist_drops_a_bearer_token_for_the_same_host() {
  run 0 ECOSYSTEM=packagist REGISTRY_URL=https://packagist.artify.monster \
    'COMPOSER_AUTH={"bearer":{"packagist.artify.monster":"old","other.example":"b"}}' &&
    expect_file "$sandbox/github_env" 'COMPOSER_AUTH={"bearer":{"other.example":"b"},"http-basic":{"packagist.artify.monster":{"username":"token","password":"tok123"}}}'
}
t_packagist() {
  run 0 ECOSYSTEM=packagist REGISTRY_URL=https://packagist.artify.monster &&
    expect_file "$sandbox/github_env" 'COMPOSER_AUTH={"http-basic":{"packagist.artify.monster":{"username":"token","password":"tok123"}}}'
}
t_packagist_keeps_the_credentials_already_in_composer_auth() {
  run 0 ECOSYSTEM=packagist REGISTRY_URL=https://packagist.artify.monster \
    'COMPOSER_AUTH={"github-oauth":{"github.com":"gh"},"http-basic":{"other.example":{"username":"u","password":"p"}}}' &&
    expect_file "$sandbox/github_env" 'COMPOSER_AUTH={"github-oauth":{"github.com":"gh"},"http-basic":{"other.example":{"username":"u","password":"p"},"packagist.artify.monster":{"username":"token","password":"tok123"}}}'
}
t_packagist_rejects_a_composer_auth_it_cannot_add_to() {
  local value
  for value in '{broken' '"text"'; do
    run 1 ECOSYSTEM=packagist REGISTRY_URL=https://packagist.artify.monster "COMPOSER_AUTH=$value" &&
      grep -q "not a JSON object" "$sandbox/stderr" && exported_nothing || return 1
  done
}
t_conan_adds_the_remote_first_and_logs_in_to_it_alone() {
  stub conan
  run 0 ECOSYSTEM=conan REGISTRY_URL=https://conan.artify.monster/ "PATH=$stubs:$PATH" &&
    expect_file "$stubs/log" "conan remote add artify https://conan.artify.monster --index 0 --force" &&
    expect_file "$sandbox/github_env" "CONAN_LOGIN_USERNAME_ARTIFY=token
CONAN_PASSWORD_ARTIFY=tok123"
}
t_helm_passes_the_token_on_stdin() {
  stub helm
  run 0 ECOSYSTEM=helm REGISTRY_URL=https://helm.artify.monster "PATH=$stubs:$PATH" && exported_nothing &&
    expect_file "$stubs/log" "helm repo add artify https://helm.artify.monster --username token --password-stdin --force-update
stdin tok123"
}
t_nuget_keeps_the_token_off_the_command_line() {
  local url=https://nuget.artify.monster/t/acme/v3/index.json
  local env='NuGetPackageSourceCredentials_artify=Username=token;Password=tok123;ValidAuthenticationTypes=Basic'
  stub dotnet
  run 0 ECOSYSTEM=nuget REGISTRY_URL=https://nuget.artify.monster/t/acme "PATH=$stubs:$PATH" &&
    expect_file "$stubs/log" "dotnet nuget add source $url --name artify
dotnet nuget list source" && expect_file "$sandbox/github_env" "$env" || return 1
  # Added by an earlier step or by the repository's own config.
  stub dotnet
  run 0 ECOSYSTEM=nuget REGISTRY_URL=https://nuget.artify.monster/t/acme "PATH=$stubs:$PATH" 'STUB_FAIL=nuget add *' &&
    expect_file "$stubs/log" "dotnet nuget add source $url --name artify
dotnet nuget update source artify --source $url
dotnet nuget list source" && expect_file "$sandbox/github_env" "$env"
}
# The variable's name has the case of `artify`, and NuGet would send an empty
# credential for a source named Artify.
t_nuget_rejects_a_source_named_in_other_case() {
  stub dotnet
  run 1 ECOSYSTEM=nuget REGISTRY_URL=https://nuget.artify.monster/t/acme "PATH=$stubs:$PATH" STUB_SOURCE=Artify &&
    grep -q "in other letter case" "$sandbox/stderr" && exported_nothing
}
t_a_client_that_fails_exports_no_token() {
  stub conan dotnet helm
  local eco
  for eco in conan nuget helm; do
    run 1 "ECOSYSTEM=$eco" "REGISTRY_URL=https://$eco.artify.monster" "PATH=$stubs:$PATH" 'STUB_FAIL=*' && exported_nothing || return 1
  done
}
t_a_missing_client_is_named() {
  bare_path
  local pair
  for pair in conan:conan nuget:dotnet helm:helm; do
    run 1 "ECOSYSTEM=${pair%:*}" "REGISTRY_URL=https://${pair%:*}.artify.monster" "PATH=$stubs" &&
      grep -q "needs \`${pair#*:}\` on the PATH" "$sandbox/stderr" && exported_nothing || return 1
  done
}
t_token_only_changes_nothing_where_no_client_config_is_written() {
  local eco url full
  for eco in ansible conda huggingface rhub rubygems terraform; do
    url="https://$eco.artify.monster"; [ "$eco" != ansible ] || url="$url/t/acme"
    run 0 "ECOSYSTEM=$eco" "REGISTRY_URL=$url" || return 1
    full="$(cat "$sandbox/github_env" "$sandbox/.netrc" "$sandbox/.gem/credentials" 2> /dev/null || true)"
    [[ "$full" == *tok123* ]] || return 1
    run 0 "ECOSYSTEM=$eco" "REGISTRY_URL=$url" EXPORT=token-only || return 1
    [ "$(cat "$sandbox/github_env" "$sandbox/.netrc" "$sandbox/.gem/credentials" 2> /dev/null || true)" = "$full" ] || { echo "  $eco differs"; return 1; }
  done
}
t_token_only_needs_no_client() {
  bare_path
  run 0 ECOSYSTEM=conan REGISTRY_URL=https://conan.artify.monster EXPORT=token-only "PATH=$stubs" &&
    expect_file "$sandbox/github_env" "CONAN_LOGIN_USERNAME_ARTIFY=token
CONAN_PASSWORD_ARTIFY=tok123" &&
    run 0 ECOSYSTEM=nuget REGISTRY_URL=https://nuget.artify.monster/t/acme EXPORT=token-only "PATH=$stubs" &&
    expect_file "$sandbox/github_env" 'NuGetPackageSourceCredentials_artify=Username=token;Password=tok123;ValidAuthenticationTypes=Basic'
}
t_agent_and_cocoapods_name_only_the_url() {
  run 0 ECOSYSTEM=agent REGISTRY_URL=https://agents.artify.monster/t/acme/ &&
    expect_file "$sandbox/github_env" "ARTIFY_AGENT_URL=https://agents.artify.monster/t/acme" &&
    run 0 ECOSYSTEM=cocoapods REGISTRY_URL=https://cocoapods.artify.monster/ &&
    expect_file "$sandbox/github_env" "ARTIFY_COCOAPODS_URL=https://cocoapods.artify.monster"
}
t_path_prefix_appends_the_ecosystem() {
  run 0 ECOSYSTEM=huggingface REGISTRY_URL=https://api.example/t/acme LAYOUT=path-prefix &&
    grep -qx 'HF_ENDPOINT=https://api.example/t/acme/huggingface' "$sandbox/github_env" &&
    run 0 ECOSYSTEM=go REGISTRY_URL=https://api.example LAYOUT=path-prefix &&
    grep -q '^GOPROXY=https://api.example/go,' "$sandbox/github_env"
}
t_rejects_white_space_in_the_url() {
  run 1 ECOSYSTEM=huggingface "REGISTRY_URL=https://huggingface.artify.monster
PATH=/evil" && grep -q "contains white space" "$sandbox/stderr" && exported_nothing
}
# One list in three places: what configure.sh takes, what it says it takes, and
# what action.yml and README.md document.
t_every_ecosystem_is_documented() {
  local eco all
  all="$(sed -n 's/.*(expected \(agent.*\) or \(.*\))"$/\1, \2/p' "$here/configure.sh" | tr -d ' ' | tr ',' '\n')"
  [ "$(echo "$all" | wc -l)" -eq 19 ] || return 1
  for eco in $all; do
    grep -qE "^  ([a-z]+ \| )*$eco( \| [a-z]+)*\)$" "$here/configure.sh" || { echo "  no branch for $eco"; return 1; }
    awk '/^  ecosystem:/{a=1;next} /^  [a-z]/{a=0} a' "$here/action.yml" | grep -qw "$eco" || { echo "  $eco is not in action.yml"; return 1; }
    [ "$(grep -cE "^\| \`?$eco\`? +\|" "$here/README.md")" -ge 2 ] || { echo "  $eco is not in both README tables"; return 1; }
  done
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
t_request_refuses_a_token_the_registry_does_not_take() {
  request 1 ECOSYSTEM=huggingface && grep -q "huggingface needs token-mode: exchange" "$sandbox/stderr" &&
    request 0 ECOSYSTEM=huggingface TOKEN_MODE=exchange && request 0 ECOSYSTEM=npm || return 1
  local mode
  for mode in direct exchange; do
    request 1 ECOSYSTEM=packagist "TOKEN_MODE=$mode" EXPORT=false && grep -q "use an Artify API key" "$sandbox/stderr" || return 1
  done
}
t_action_checks_the_ecosystem_before_it_mints_a_token() {
  awk '/- id: request/{a=1} /- id: token/{a=0} a' "$here/action.yml" | grep -qF 'ECOSYSTEM: ${{ inputs.ecosystem }}'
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
