#!/usr/bin/env bash
#
# Validates artify-setup's token inputs and prints the OIDC exchange request
# body. Called by action.yml; kept as a script so test.sh can run it with fixed
# inputs, like configure.sh.
#
# Inputs (environment):
#   ECOSYSTEM    optional: refused here, before a token is minted, when its
#                registry does not take the kind of token asked for
#   TOKEN_MODE   direct (default) | exchange
#   SCOPES       optional, exchange only: scopes to request, separated by commas
#                or whitespace, e.g. "packages:read". The endpoint may only
#                narrow what the trust binding grants, so a write request
#                against a read-only binding fails closed.
#   TTL_SECONDS  optional, exchange only: token lifetime in whole seconds.
#   EXPORT       true (default) | false | token-only
#
# Output, in $GITHUB_OUTPUT format on stdout:
#   export=<true|false|token-only>
#                        the normalized flag; the action gates on this, never on
#                        the raw input, so an explicit `export: ''` means the
#                        default here and there alike
#   body=<json>          the exchange request body (empty in direct mode)
# A scope or TTL in direct mode is an error rather than ignored: the JWT cannot
# be narrowed, so asking for less and getting more must not pass.
set -euo pipefail

ECOSYSTEM="${ECOSYSTEM:-}"
TOKEN_MODE="${TOKEN_MODE:-direct}"
SCOPES="${SCOPES:-}"
TTL_SECONDS="${TTL_SECONDS:-}"
EXPORT="${EXPORT:-true}"

# Workflow-command escaping (%, CR, LF), so an input echoed in the message can
# never start a second `::command::` line.
die() {
  local m="artify-setup: $*"
  m="${m//%/%25}"; m="${m//$'\r'/%0D}"; m="${m//$'\n'/%0A}"
  echo "::error::$m" >&2
  exit 1
}

case "$EXPORT" in
  true | false | token-only) ;;
  *) die "export must be 'true', 'false' or 'token-only' (got '$EXPORT')" ;;
esac

# These two registries look the credential up among their API keys and don't
# verify a GitHub OIDC token. An exchanged token is such a key, but packagist
# also wants a prefix that it doesn't have.
case "$ECOSYSTEM:$TOKEN_MODE" in
  packagist:*) die "the packagist registry does not take GitHub OIDC tokens or exchanged ones yet: use an Artify API key instead of this action" ;;
  huggingface:direct) die "huggingface needs token-mode: exchange (its registry does not take the GitHub OIDC token itself)" ;;
esac

case "$TOKEN_MODE" in
  direct)
    [ -z "$SCOPES" ] || die "scopes needs token-mode: exchange (the OIDC JWT cannot be narrowed)"
    [ -z "$TTL_SECONDS" ] || die "ttl-seconds needs token-mode: exchange"
    printf 'export=%s\nbody=\n' "$EXPORT"
    exit 0
    ;;
  exchange) ;;
  *) die "unknown token-mode '$TOKEN_MODE' (expected direct or exchange)" ;;
esac

fields=()
if [ -n "$SCOPES" ]; then
  items=""
  # Split with read, never an unquoted expansion: `*` is a legal scope
  # character, and pathname expansion would turn `*:*` into file names.
  # `-d ''` reads to the end of the input, not to the first newline, so a
  # multi-line `scopes: |` block keeps every line; read then returns 1 at EOF.
  IFS=$', \t\n' read -r -d '' -a scope_list <<< "$SCOPES" || true
  for s in "${scope_list[@]}"; do
    [ -n "$s" ] || continue
    case "$s" in
      *[!A-Za-z0-9:._*-]*) die "scope '$s' has a character outside [A-Za-z0-9:._*-]" ;;
      ?*:?*) case "${s#*:}" in *:*) die "scope '$s' must look like resource:action, e.g. packages:read" ;; esac ;;
      *) die "scope '$s' must look like resource:action, e.g. packages:read" ;;
    esac
    items="${items:+$items,}\"$s\""
  done
  # A scopes input that names no scope (only spaces or commas) fails, never
  # falls back to an empty body: that would take the binding's full grant.
  [ -n "$items" ] || die "scopes names no scope (got '$SCOPES'); leave it empty to take the binding's full grant"
  fields+=("\"scopes\":[$items]")
fi
if [ -n "$TTL_SECONDS" ]; then
  case "$TTL_SECONDS" in
    *[!0-9]* | 0*) die "ttl-seconds must be a positive whole number with no leading zero (got '$TTL_SECONDS')" ;;
  esac
  fields+=("\"ttl_seconds\":$TTL_SECONDS")
fi

body="$(IFS=,; printf '{%s}' "${fields[*]+"${fields[*]}"}")"
printf 'export=%s\nbody=%s\n' "$EXPORT" "$body"
