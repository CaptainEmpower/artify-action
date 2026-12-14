#!/usr/bin/env bash
#
# Configures a registry client for artify-setup. Called by action.yml; kept as a
# script so tests can run it with fixed inputs (see test.sh).
#
# Inputs (environment):
#   ECOSYSTEM     npm | pypi | cargo | maven | docker | generic
#   REGISTRY_URL  the registry base URL (see LAYOUT)
#   LAYOUT        subdomain (default) | path-prefix
#   NPM_SCOPE     optional npm scope, e.g. @acme
#   CARGO_REGISTRY_NAME  cargo registry name (default artify): the
#                 [registries.<name>] table and CARGO_REGISTRIES_<NAME>_TOKEN
#   ARTIFY_TOKEN  the credential to configure
#   EXPORT        true (default) | token-only. With token-only this script
#                 writes no file and runs no CLI login: it only appends the
#                 environment variables the ecosystem's client reads the
#                 credential from, leaving every client config file to the
#                 caller. For the ecosystems whose credential IS a file
#                 (npm) or a CLI login (docker), and for generic, whose only
#                 credential is ARTIFY_TOKEN itself, token-only is refused
#                 rather than silently doing nothing.
#   HOME, GITHUB_ENV
#
# Layouts:
#   subdomain    One host per ecosystem, the registry at its root. This is how
#                artify.monster is deployed: https://npm.artify.monster,
#                https://cargo.artify.monster, https://pypi.artify.monster,
#                https://maven.artify.monster.
#   path-prefix  One base URL with /npm/, /pypi/, /cargo/, /maven/ under it, as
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
case "$ARTIFY_TOKEN" in
  *$'\n'*|*$'\r'*) die "the token contains a line break" ;;
esac
# `false` never reaches this script -- the action skips the step -- so it is not
# accepted here: a caller passing it is confused about what this script does.
case "$EXPORT" in
  true | token-only) ;;
  *) die "export must be 'true' or 'token-only' here (got '$EXPORT')" ;;
esac

# True when the caller owns the client config and wants only the credential
# variables. Each branch below uses it to skip its file write or CLI login.
token_only() { [ "$EXPORT" = token-only ]; }
# Refuse, rather than export nothing, where the credential is not a variable.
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

case "$ECOSYSTEM" in
  npm)
    no_token_only "npm reads the token from ~/.npmrc, not an environment variable; use export: false and write the credential yourself from the \`token\` output"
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
    # Cargo's environment form of a registry name: upper case, '-' as '_'.
    token_var="CARGO_REGISTRIES_$(printf '%s' "$CARGO_REGISTRY_NAME" | tr 'a-z-' 'A-Z_')_TOKEN"
    # With token-only the caller declares [registries.<name>] themselves -- a
    # repository that Dependabot must also resolve has to commit it to
    # .cargo/config.toml, and a second table written here would be a second
    # source of truth for the index URL.
    if ! token_only; then
      mkdir -p "$HOME/.cargo"
      {
        echo "[registries.${CARGO_REGISTRY_NAME}]"
        echo "index = \"sparse+$(ecosystem_url cargo)\""
      } >> "$HOME/.cargo/config.toml"
    fi
    echo "${token_var}=${ARTIFY_TOKEN}" >> "$GITHUB_ENV"
    # The registry is auth-required (its config.json), and cargo then sends a token
    # only through a configured credential provider. Set by environment, so no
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
    no_token_only "a docker login writes the credential to the client's config, not to an environment variable; use export: false and log in yourself from the \`token\` output"
    printf '%s' "${ARTIFY_TOKEN}" | docker login "${host}" -u oidc --password-stdin
    ;;
  generic)
    no_token_only "it has no client of its own, so its only credential is ARTIFY_TOKEN, which token-only does not export; use export: false and read the \`token\` output"
    echo "ARTIFY_REGISTRY_URL=${base}" >> "$GITHUB_ENV"
    ;;
  *)
    die "unknown ecosystem '$ECOSYSTEM' (expected npm, pypi, cargo, maven, docker or generic)"
    ;;
esac

if token_only; then
  echo "::notice::Exported ${ECOSYSTEM} credential variables for ${base} (${LAYOUT} layout) using GitHub OIDC; wrote no client config"
else
  echo "::notice::Configured ${ECOSYSTEM} client for ${base} (${LAYOUT} layout) using GitHub OIDC"
fi
