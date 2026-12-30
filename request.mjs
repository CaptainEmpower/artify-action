// Validates artify-setup's token inputs and builds the OIDC exchange request
// body. action.yml calls it before it mints a token; artify-setup.test.mjs runs
// it with fixed inputs.

export class InputError extends Error {
  constructor(message) {
    super(`artify-setup: ${message}`);
  }
}

/**
 * Inputs, by name in `env`:
 *   ECOSYSTEM    refused here, before a token is minted, when its registry does
 *                not take the kind of token asked for
 *   TOKEN_MODE   direct (default) | exchange
 *   SCOPES       optional, exchange only: scopes to request, separated by commas
 *                or white space, e.g. "packages:read". The endpoint may only
 *                narrow what the trust binding grants, so a write request
 *                against a read-only binding fails closed.
 *   TTL_SECONDS  optional, exchange only: token lifetime in whole seconds
 *   EXPORT       true (default) | false | token-only
 *
 * Returns the normalized `export` flag, which the action gates on (never the raw
 * input, so an explicit `export: ''` means the default here and there alike),
 * and `body`, the exchange request as JSON, empty in direct mode.
 *
 * A scope or lifetime in direct mode is an error rather than ignored: the JWT
 * cannot be narrowed, so asking for less and getting more must not pass.
 */
export function request(env) {
  const mode = env.TOKEN_MODE || 'direct';
  const scopes = env.SCOPES || '';
  const ttl = env.TTL_SECONDS || '';
  const exportFlag = env.EXPORT || 'true';

  if (!['true', 'false', 'token-only'].includes(exportFlag)) {
    throw new InputError(`export must be 'true', 'false' or 'token-only' (got '${exportFlag}')`);
  }
  if (!['direct', 'exchange'].includes(mode)) {
    throw new InputError(`unknown token-mode '${mode}' (expected direct or exchange)`);
  }

  // These two registries look the credential up among their API keys and don't
  // verify a GitHub OIDC token. An exchanged token is such a key, but packagist
  // also wants a prefix that it doesn't have.
  if (env.ECOSYSTEM === 'packagist') {
    throw new InputError('the packagist registry does not take GitHub OIDC tokens or exchanged ones yet: use an Artify API key instead of this action');
  }
  if (env.ECOSYSTEM === 'huggingface' && mode === 'direct') {
    throw new InputError('huggingface needs token-mode: exchange (its registry does not take the GitHub OIDC token itself)');
  }

  if (mode === 'direct') {
    if (scopes) throw new InputError('scopes needs token-mode: exchange (the OIDC JWT cannot be narrowed)');
    if (ttl) throw new InputError('ttl-seconds needs token-mode: exchange');
    return { export: exportFlag, body: '' };
  }

  const body = {};
  if (scopes) {
    body.scopes = scopes.split(/[\s,]+/).filter(Boolean);
    // A scopes input that names no scope (only spaces or commas) fails, never
    // falls back to an empty body: that would take the binding's full grant.
    if (body.scopes.length === 0) {
      throw new InputError(`scopes names no scope (got '${scopes}'); leave it empty to take the binding's full grant`);
    }
    for (const scope of body.scopes) {
      if (/[^A-Za-z0-9:._*-]/.test(scope)) {
        throw new InputError(`scope '${scope}' has a character outside [A-Za-z0-9:._*-]`);
      }
      if (!/^[^:]+:[^:]+$/.test(scope)) {
        throw new InputError(`scope '${scope}' must look like resource:action, e.g. packages:read`);
      }
    }
  }
  if (ttl) {
    if (!/^[1-9][0-9]*$/.test(ttl)) {
      throw new InputError(`ttl-seconds must be a positive whole number with no leading zero (got '${ttl}')`);
    }
    body.ttl_seconds = Number(ttl);
  }
  return { export: exportFlag, body: JSON.stringify(body) };
}
