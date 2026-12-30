#!/usr/bin/env bash
#
# Configures a registry client for artify-setup. Called by action.yml; kept as a
# script so tests can run it with fixed inputs (see test.sh).
#
# Inputs (environment):
#   ECOSYSTEM     agent | ansible | cargo | cocoapods | conan | conda | docker |
#                 generic | go | helm | huggingface | maven | npm | nuget |
#                 packagist | pypi | rhub | rubygems | terraform
#   REGISTRY_URL  the registry base URL (see LAYOUT)
#   LAYOUT        subdomain (default) | path-prefix
#   NPM_SCOPE     optional npm scope, e.g. @acme
#   CARGO_REGISTRY_NAME  cargo registry name (default artify): the
#                 [registries.<name>] table in config.toml and credentials.toml
#   ARTIFY_TOKEN  the credential to configure
#   EXPORT        true (default) | token-only. With token-only this script
#                 writes no client config file and runs no CLI login: it only
#                 delivers the credential where the ecosystem's client reads it
#                 ($CARGO_HOME/credentials.toml + static provider env for cargo;
#                 ~/.netrc for go and conda; ~/.gem/credentials for rubygems;
#                 env vars for the others), leaving
#                 config files such as config.toml to the caller. For the
#                 ecosystems whose credential lives inside the client config
#                 file itself (npm, helm) or a CLI login (docker), and for
#                 agent, cocoapods and generic, whose only credential is
#                 ARTIFY_TOKEN itself, token-only is refused rather than
#                 silently doing nothing.
#   HOME, GITHUB_ENV, and optionally CARGO_HOME, NETRC, COMPOSER_AUTH
#
# Where a client names its registries, this one is called `artify`: the server
# (ansible), remote (conan), repository (helm) or source (nuget).
#
# Layouts:
#   subdomain    One host per ecosystem, the registry at its root. This is how
#                artify.monster is deployed: https://npm.artify.monster,
#                https://cargo.artify.monster, https://pypi.artify.monster,
#                https://maven.artify.monster.
#   path-prefix  One base URL with /<ecosystem>/ (/npm/, /pypi/, ...) under it, as
#                tenant-scoped routes (/t/<tenant>/<ecosystem>/*) lay them out. Pass the base, e.g. https://api.example/t/acme.
set -euo pipefail

: "${ECOSYSTEM:?ECOSYSTEM is required}"
: "${REGISTRY_URL:?REGISTRY_URL is required}"
: "${ARTIFY_TOKEN:?ARTIFY_TOKEN is required}"
LAYOUT="${LAYOUT:-subdomain}"
NPM_SCOPE="${NPM_SCOPE:-}"
CARGO_REGISTRY_NAME="${CARGO_REGISTRY_NAME:-artify}"
EXPORT="${EXPORT:-true}"

# Workflow-command escaping (%, CR, LF), so an input echoed in the message can
# never start a second `::command::` line.
die() {
  local m="artify-setup: $*"
  m="${m//%/%25}"; m="${m//$'\r'/%0D}"; m="${m//$'\n'/%0A}"
  echo "::error::$m" >&2
  exit 1
}

case "$REGISTRY_URL" in
  https://*|http://*) ;;
  *) die "registry-url must start with https:// (got '$REGISTRY_URL')" ;;
esac
# It ends up in $GITHUB_ENV lines and in files whose fields a space separates.
case "$REGISTRY_URL" in
  *[[:space:]]*) die "registry-url contains white space (got '$REGISTRY_URL')" ;;
esac
case "$ARTIFY_TOKEN" in
  *$'\n'*|*$'\r'*) die "the token contains a line break" ;;
esac
# `false` never reaches this script -- the action skips the step -- so it is not
# accepted here: a caller passing it is confused about what this script does.
case "$EXPORT" in
  true | token-only) ;;
  *) die "export must be 'true' or 'token-only' here (got '$EXPORT')" ;;
esac

# True when the caller owns the client config and wants only the credentials.
# Each branch below uses it to skip its client config file write or CLI login.
token_only() { [ "$EXPORT" = token-only ]; }
# Refuse, rather than configuring nothing, where the credential cannot be
# written without touching client config (or is ARTIFY_TOKEN itself).
# An `if`, not `token_only && die`: that form returns 1 in the common case, and
# `set -e` would abort the script on the call itself.
no_token_only() {
  if token_only; then
    die "export: token-only is not available for $ECOSYSTEM: $1"
  fi
}

base="${REGISTRY_URL%/}"                     # no trailing slash
host_and_path="${base#*://}"                 # npm keys auth on host + path
host="${host_and_path%%/*}"

# The URL a client should use for an ecosystem under the chosen layout.
ecosystem_url() {
  case "$LAYOUT" in
    subdomain) printf '%s/' "$base" ;;
    path-prefix) printf '%s/%s/' "$base" "$1" ;;
    *) die "unknown layout '$LAYOUT' (expected subdomain or path-prefix)" ;;
  esac
}

set_env() { printf '%s=%s\n' "$1" "$2" >> "$GITHUB_ENV"; }

# The registry names the tenant in its path, and answers 404 without it. Only a
# host's root is certain to be wrong; path-prefix always has a path.
require_tenant_path() {
  local url; url="$(ecosystem_url "$ECOSYSTEM")"
  case "${url#*://}" in
    */?*) ;;
    *) die "registry-url needs the tenant for $ECOSYSTEM, e.g. $1 (got '$REGISTRY_URL')" ;;
  esac
}

# Put the text on standard input in a credentials file, mode 0600. A symbolic
# link is written through, so the file it points to stays the one in use.
write_private() {
  local file="$1"
  (
    umask 077
    mkdir -p "$(dirname "$file")"
    tmp="$(mktemp "$file.XXXXXX")"
    trap 'rm -f "$tmp"' EXIT
    cat > "$tmp"
    if [ -L "$file" ]; then
      chmod 600 "$file" 2> /dev/null || true   # it may not exist yet
      cat "$tmp" > "$file"
    else
      mv -f "$tmp" "$file"
      trap - EXIT
    fi
  )
}

# netrc_without <file> <machine>... ; prints the file without the entries for
# those machines, whatever lines they are spread over.
netrc_without() {
  local file="$1"; shift
  awk -v machines="$*" '
    BEGIN { n = split(machines, list, " "); for (i = 1; i <= n; i++) ours[list[i]] = 1 }
    macro { print; if ($0 ~ /^[[:space:]]*$/) macro = 0; next }
    {
      rest = $0; out = ""; dropped = 0
      while (match(rest, /[^[:space:]]+/)) {
        lead = substr(rest, 1, RSTART - 1); word = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        if (value == "machine") {
          skip = (word in ours); value = ""
          if (!skip) { out = out held lead word } else dropped = 1
          continue
        }
        if (value != "") value = ""
        else if (word ~ /^#/) { out = out lead word rest; break }
        else if (word == "machine") { value = word; held = lead word; skip = 0; dropped = 1; continue }
        else if (word == "default") skip = 0
        else if (word == "macdef") { skip = 0; macro = 1 }
        else if (word == "login" || word == "password" || word == "account") value = word
        if (skip) dropped = 1; else out = out lead word
      }
      if (value == "machine") held = held " "
      if (out != "" || !dropped) print out
    }
  ' "$file"
}

# The credential for the clients that read ~/.netrc, for this host only. Any
# entry the file has for the host is replaced: go and curl use the first one,
# conda the last. Go 1.24 and later look for the port as well, the others don't.
write_netrc() {
  local file="${NETRC:-$HOME/.netrc}" machine="${host%%:*}" name text
  local names="$machine"
  if [ "$ECOSYSTEM" = go ] && [ "$host" != "$machine" ]; then names="$host $machine"; fi
  text="$(
    for name in $names; do printf 'machine %s login token password %s\n' "$name" "$ARTIFY_TOKEN"; done
    # shellcheck disable=SC2086 # one argument per name
    if [ -f "$file" ]; then netrc_without "$file" $names; fi
  )"
  printf '%s\n' "$text" | write_private "$file"
}

# The key for one host in RubyGems' credentials file, a flat YAML map. `gem`
# sends GEM_HOST_API_KEY to whichever host a push goes to, and a gemspec can
# name another one (allowed_push_host), so the token is not put there.
write_gem_credentials() {
  local file="$HOME/.gem/credentials" url="$1" text
  text="$(
    if [ -f "$file" ]; then
      awk -v url="$url" '
        { key = $0; gsub(/["\047]/, "", key) }
        index(key, url ": ") != 1 && index(key, url "/: ") != 1
      ' "$file"
    else
      echo '---'
    fi
    printf '%s: %s\n' "$url" "$ARTIFY_TOKEN"
  )"
  printf '%s\n' "$text" | write_private "$file"
}

require_command() {
  command -v "$1" > /dev/null 2>&1 || die "ecosystem $ECOSYSTEM needs \`$1\` on the PATH: install it in an earlier step"
}

# Write or replace [registries.<name>] in $CARGO_HOME/credentials.toml (or
# legacy $CARGO_HOME/credentials when present, matching Cargo's lookup order)
# with mode 0600, preserving any other registry tables. Keeps the per-run token
# out of $GITHUB_ENV (CARGO_REGISTRIES_<NAME>_TOKEN), because
# Swatinem/rust-cache hashes every CARGO* env var value into its restore key
# and would otherwise miss on every run.
write_cargo_credentials() {
  local cargo_home="$1" name="$2" token="$3"
  local creds="$cargo_home/credentials.toml"
  if [ -f "$cargo_home/credentials" ]; then
    creds="$cargo_home/credentials"
  fi
  local toml_token="$token"
  toml_token="${toml_token//\\/\\\\}"
  toml_token="${toml_token//\"/\\\"}"
  (
    umask 077
    tmp="$(mktemp "$cargo_home/.credentials.toml.XXXXXX")"
    trap 'rm -f "$tmp"' EXIT
    if [ -f "$creds" ]; then
      awk -v name="$name" '
        BEGIN {
          pat = "^\\[[[:space:]]*(\"registries\"|\047registries\047|registries)[[:space:]]*\\.[[:space:]]*(\"" name "\"|\047" name "\047|" name ")[[:space:]]*\\]$"
        }
        {
          trimmed = $0
          sub(/[[:space:]]*#.*/, "", trimmed)
          sub(/^[[:space:]]+/, "", trimmed)
          sub(/[[:space:]]+$/, "", trimmed)
          if (substr(trimmed, 1, 1) == "[") {
            skip = (trimmed ~ pat)
          }
          if (!skip) print
        }
      ' "$creds" > "$tmp"
    fi
    printf '[registries.%s]\ntoken = "%s"\n' "$name" "$toml_token" >> "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$creds"
    trap - EXIT
  )
}

case "$ECOSYSTEM" in
  npm)
    no_token_only "npm stores the token inside ~/.npmrc alongside registry config; use export: false and write the credential yourself from the \`token\` output"
    if [ -n "$NPM_SCOPE" ]; then
      case "$NPM_SCOPE" in @?*) ;; *) die "scope must look like @name (got '$NPM_SCOPE')" ;; esac
    fi
    url="$(ecosystem_url npm)"
    {
      if [ -n "$NPM_SCOPE" ]; then
        echo "${NPM_SCOPE}:registry=${url}"
      else
        echo "registry=${url}"
      fi
      echo "//${url#*://}:_authToken=${ARTIFY_TOKEN}"
    } >> "$HOME/.npmrc"
    chmod 600 "$HOME/.npmrc"
    ;;
  pypi)
    # twine reads these; the password is the token (username __token__). All
    # three are environment variables, so token-only writes the same three. It
    # still withholds the generic ARTIFY_TOKEN, which action.yml appends after
    # this script and only when export is true.
    {
      echo "TWINE_USERNAME=__token__"
      echo "TWINE_PASSWORD=${ARTIFY_TOKEN}"
      echo "TWINE_REPOSITORY_URL=$(ecosystem_url pypi)legacy/"
    } >> "$GITHUB_ENV"
    ;;
  cargo)
    case "$CARGO_REGISTRY_NAME" in
      '' | [!a-z]* | *[!a-z0-9_-]*) die "cargo-registry-name must match [a-z][a-z0-9_-]* (got '$CARGO_REGISTRY_NAME')" ;;
    esac
    cargo_home="${CARGO_HOME:-$HOME/.cargo}"
    mkdir -p "$cargo_home"
    # With token-only the caller declares [registries.<name>] themselves -- a
    # repository that Dependabot must also resolve has to commit it to
    # .cargo/config.toml, and a second table written here would be a second
    # source of truth for the index URL.
    if ! token_only; then
      {
        echo "[registries.${CARGO_REGISTRY_NAME}]"
        echo "index = \"sparse+$(ecosystem_url cargo)\""
      } >> "$cargo_home/config.toml"
    fi
    # Write the rotating token to credentials.toml rather than exporting
    # CARGO_REGISTRIES_<NAME>_TOKEN to $GITHUB_ENV: Swatinem/rust-cache hashes
    # every CARGO* environment variable's value into its cache key, so a
    # per-run token in $GITHUB_ENV makes every run a cache miss. Cargo reads
    # credentials.toml natively via `cargo:token`, and a later publish step's
    # step-local CARGO_REGISTRIES_<NAME>_TOKEN env var still takes precedence.
    write_cargo_credentials "$cargo_home" "$CARGO_REGISTRY_NAME" "$ARTIFY_TOKEN"
    # The registry is auth-required (its config.json), and cargo then sends a
    # token only through a configured credential provider. Static string, so it
    # never rotates Swatinem/rust-cache's key, and set by environment so no
    # second [registry] table lands in a config.toml that already has one.
    echo "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS=cargo:token" >> "$GITHUB_ENV"
    ;;
  maven)
    # Consumed by a settings.xml using these env placeholders. Both are
    # environment variables, so token-only writes the same two. It still
    # withholds the generic ARTIFY_TOKEN, which action.yml appends after this
    # script and only when export is true.
    echo "ARTIFY_MAVEN_URL=$(ecosystem_url maven)" >> "$GITHUB_ENV"
    echo "ARTIFY_MAVEN_TOKEN=${ARTIFY_TOKEN}" >> "$GITHUB_ENV"
    ;;
  docker)
    no_token_only "a docker login writes the credential into docker's client config via CLI login; use export: false and log in yourself from the \`token\` output"
    printf '%s' "${ARTIFY_TOKEN}" | docker login "${host}" -u oidc --password-stdin
    ;;
  generic)
    no_token_only "it has no client of its own, so its only credential is ARTIFY_TOKEN, which token-only does not export; use export: false and read the \`token\` output"
    echo "ARTIFY_REGISTRY_URL=${base}" >> "$GITHUB_ENV"
    ;;
  agent | cocoapods)
    # Plain HTTP with a Bearer token, like generic: agent-service has no client
    # of its own, and `pod` cannot read a private registry with a credential.
    no_token_only "requests to it carry ARTIFY_TOKEN, which token-only does not export; use export: false and read the \`token\` output"
    url="$(ecosystem_url "$ECOSYSTEM")"
    case "$ECOSYSTEM" in
      agent) set_env ARTIFY_AGENT_URL "${url%/}" ;;
      cocoapods) set_env ARTIFY_COCOAPODS_URL "${url%/}" ;;
    esac
    ;;
  ansible)
    # All environment, so token-only writes the same. The list names artify
    # alone on purpose: with a second server, ansible-galaxy installs the
    # highest version found on either, so a public collection could replace a
    # private one of the same name.
    require_tenant_path https://ansible.artify.monster/t/acme
    url="$(ecosystem_url ansible)"
    set_env ANSIBLE_GALAXY_SERVER_LIST artify
    set_env ANSIBLE_GALAXY_SERVER_ARTIFY_URL "$url"
    set_env ANSIBLE_GALAXY_SERVER_ARTIFY_TOKEN "$ARTIFY_TOKEN"
    ;;
  conan)
    # Conan logs in by itself with these, for the remote named artify only.
    if ! token_only; then
      require_command conan
      url="$(ecosystem_url conan)"
      # First, so a private package wins over one of the same name elsewhere.
      conan remote add artify "${url%/}" --index 0 --force
    fi
    set_env CONAN_LOGIN_USERNAME_ARTIFY token
    set_env CONAN_PASSWORD_ARTIFY "$ARTIFY_TOKEN"
    ;;
  conda)
    # conda, mamba and micromamba read ~/.netrc, so the channel URL holds no
    # token. Which channels to use, and their order, stays with the caller.
    url="$(ecosystem_url conda)"
    write_netrc
    set_env ARTIFY_CONDA_CHANNEL "${url%/}"
    ;;
  go)
    # go takes the credential for a proxy from ~/.netrc.
    require_tenant_path https://go.artify.monster/acme
    url="$(ecosystem_url go)"
    write_netrc
    if ! token_only; then
      # Go's own default list behind it: go asks the next one only after a 404 or
      # 410, so a refused token stops there.
      set_env GOPROXY "${url%/},https://proxy.golang.org,direct"
    fi
    ;;
  helm)
    no_token_only "helm keeps the credential in repositories.yaml beside the repository; use export: false and run \`helm repo add\` yourself with the \`token\` output"
    require_command helm
    url="$(ecosystem_url helm)"
    printf '%s' "$ARTIFY_TOKEN" | helm repo add artify "${url%/}" --username token --password-stdin --force-update
    ;;
  huggingface)
    # All environment, so token-only writes the same.
    url="$(ecosystem_url huggingface)"
    set_env HF_ENDPOINT "${url%/}"
    set_env HF_TOKEN "$ARTIFY_TOKEN"
    ;;
  nuget)
    # NuGet reads the credential of the source `artify` from this variable, for
    # restore and push, so it is in no config file and on no command line.
    if ! token_only; then
      require_command dotnet
      url="$(ecosystem_url nuget)v3/index.json"
      if ! added="$(dotnet nuget add source "$url" --name artify 2>&1)"; then
        # Usually `artify` is there already. If not, only the first error says why.
        dotnet nuget update source artify --source "$url" || die "dotnet nuget add source: $added"
      fi
      # NuGet ignores the case of a source's name, but not that of the variable.
      sources="$(dotnet nuget list source)"
      case "$sources" in
        *" artify ["*) ;;
        *) die "a NuGet source is named like 'artify' in other letter case: rename it to artify" ;;
      esac
    fi
    set_env NuGetPackageSourceCredentials_artify "Username=token;Password=${ARTIFY_TOKEN};ValidAuthenticationTypes=Basic"
    ;;
  packagist)
    # request.sh refuses this ecosystem until its registry takes these tokens.
    # All environment, so token-only writes the same; composer.json names the
    # repository. COMPOSER_AUTH holds the credentials for every host, so one
    # that is already set (a GitHub token, say) is added to.
    # A bearer token for this host would win over ours, so it is dropped.
    auth="{\"http-basic\":{\"${host}\":{\"username\":\"token\",\"password\":\"${ARTIFY_TOKEN}\"}}}"
    if [ -n "${COMPOSER_AUTH:-}" ]; then
      require_command jq
      auth="$(printf '%s\n%s' "$COMPOSER_AUTH" "$auth" | jq -cse --arg host "$host" '
        if length == 2 and (.[0] | type) == "object" then .[0] * .[1] else error end
        | if .bearer then del(.bearer[$host]) else . end' 2> /dev/null)" ||
        die "COMPOSER_AUTH is already set and is not a JSON object"
    fi
    set_env COMPOSER_AUTH "$auth"
    ;;
  rhub)
    # R has no setting for a credential: the caller passes it as a header (see
    # README.md). Both are environment variables, so token-only writes the same.
    url="$(ecosystem_url rhub)"
    set_env ARTIFY_RHUB_URL "${url%/}"
    set_env ARTIFY_RHUB_TOKEN "$ARTIFY_TOKEN"
    ;;
  rubygems)
    # No client config, so token-only writes the same. gem push, yank and owner
    # use RUBYGEMS_HOST and the credentials file; Bundler the variable, whose name
    # is the host (. is __ and - is ___), so a Gemfile names the source without a
    # credential.
    url="$(ecosystem_url rubygems)"
    machine="${host%%:*}"
    machine="${machine//-/___}"; machine="${machine//./__}"
    set_env RUBYGEMS_HOST "${url%/}"
    write_gem_credentials "${url%/}"
    if [ -n "${GEM_HOST_API_KEY:-}" ]; then
      echo "::warning::GEM_HOST_API_KEY is set, and gem uses it instead of the Artify token, for every host"
    fi
    set_env "BUNDLE_$(printf '%s' "$machine" | tr '[:lower:]' '[:upper:]')" "token:${ARTIFY_TOKEN}"
    ;;
  terraform)
    # Terraform 1.2 and later and OpenTofu read the credential for a host from a
    # variable named after it (. is _ and - is __), so token-only writes the same.
    case "$host" in
      *:*) die "terraform reads no credential from the environment for a host with a port (got '$host')" ;;
    esac
    # They address a registry by its host alone.
    if [ "$LAYOUT" != subdomain ] || [ "$host_and_path" != "$host" ]; then
      die "terraform needs a host of its own, without a path or layout: path-prefix (got '$REGISTRY_URL')"
    fi
    machine="${host//-/__}"
    set_env "TF_TOKEN_${machine//./_}" "$ARTIFY_TOKEN"
    ;;
  *)
    die "unknown ecosystem '$ECOSYSTEM' (expected agent, ansible, cargo, cocoapods, conan, conda, docker, generic, go, helm, huggingface, maven, npm, nuget, packagist, pypi, rhub, rubygems or terraform)"
    ;;
esac

if token_only; then
  echo "::notice::Configured ${ECOSYSTEM} credentials for ${base} (${LAYOUT} layout) using GitHub OIDC; wrote no client config"
else
  echo "::notice::Configured ${ECOSYSTEM} client for ${base} (${LAYOUT} layout) using GitHub OIDC"
fi
