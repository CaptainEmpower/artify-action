# `artify-setup`

Authenticate to Artify registries from GitHub Actions using a **short-lived
GitHub OIDC token** instead of a long-lived `ARTIFY_TOKEN` secret.

The action mints an OIDC token (audience `https://artify.monster` by default),
exports it as `ARTIFY_TOKEN`, and configures the chosen registry CLI. Artify
verifies the token server-side and maps the repository to a tenant via the
central trust policy (no stored secret involved).

## Prerequisites

1. The workflow must grant `permissions: id-token: write`.
2. An admin must register a trust binding for your repository in Artify
   (repository → tenant + scopes). Without a binding the registry returns 401
   (fail closed).

## Usage

```yaml
permissions:
  id-token: write   # required to mint the OIDC token
  contents: read

steps:
  - uses: actions/checkout@v4

  # npm
  - uses: ./.github/actions/artify-setup
    with:
      ecosystem: npm
      registry-url: https://acme.artify.dev
      scope: '@acme'          # optional, for a scoped registry
  - run: npm publish

  # PyPI (twine)
  - uses: ./.github/actions/artify-setup
    with:
      ecosystem: pypi
      registry-url: https://acme.artify.dev
  - run: twine upload dist/*  # uses TWINE_* env exported by the action

  # Cargo
  - uses: ./.github/actions/artify-setup
    with:
      ecosystem: cargo
      registry-url: https://acme.artify.dev
  - run: cargo publish --registry artify

  # Docker / OCI
  - uses: ./.github/actions/artify-setup
    with:
      ecosystem: docker
      registry-url: https://acme.artify.dev
  - run: docker push acme.artify.dev/my-image:latest
```

## Inputs

| Input          | Required | Default              | Notes                                                        |
| -------------- | -------- | -------------------- | ------------------------------------------------------------ |
| `ecosystem`    | yes      | —                    | `npm` \| `pypi` \| `cargo` \| `maven` \| `docker` \| `generic` |
| `registry-url` | yes      | —                    | Your tenant base URL, e.g. `https://acme.artify.dev`         |
| `audience`     | no       | `https://artify.monster` | Must match `GITHUB_OIDC_AUDIENCE` in `registry-core`         |
| `scope`        | no       | —                    | npm scope (e.g. `@acme`) for a scoped registry               |

## Output

- `token` — the minted OIDC token (also exported as `ARTIFY_TOKEN` and masked).

## How it maps to server-side auth

The token is a standard `Bearer`/Basic credential to the registry. Artify's
shared auth middleware tries GitHub OIDC before API keys for every
credential-presentation style (npm `Bearer`, Cargo raw token, PyPI/Maven
Basic-auth password, NuGet `X-API-Key`), so the same token works across
ecosystems. See ADR-0075 and ADR-0076.
