# `artify-setup`

Authenticate to Artify registries from GitHub Actions using a **short-lived
GitHub OIDC token** instead of a long-lived `ARTIFY_TOKEN` secret.

The action mints an OIDC token (audience `https://artify.monster` by default),
exports it as `ARTIFY_TOKEN`, and configures the chosen registry CLI. Artify
verifies the token server-side and maps the repository to a tenant via the
central trust policy (no stored secret involved).

## Prerequisites

1. The workflow must grant `permissions: id-token: write`.
2. The repository's GitHub organization is linked to the tenant (an owner, once),
   and the repository is bound to it with scopes (an owner or admin). Both are on
   the console's GitHub & CI page; `docs/deployment/REGISTRY_CI_OIDC.md` has every
   way. Without a binding the registry returns 401 (fail closed).

## Usage

On artify.monster every ecosystem has its own host and the registry is served at
its root, so `registry-url` is that host (the default `layout: subdomain`):

| Ecosystem | `registry-url`                  | What the action configures                                  |
| --------- | ------------------------------- | ----------------------------------------------------------- |
| npm       | `https://npm.artify.monster`    | `.npmrc`: `<scope>:registry=https://npm.artify.monster/` + auth |
| pypi      | `https://pypi.artify.monster`   | `TWINE_REPOSITORY_URL=https://pypi.artify.monster/legacy/`  |
| cargo     | `https://cargo.artify.monster`  | `index = "sparse+https://cargo.artify.monster/"`, the token and the `cargo:token` credential provider |
| maven     | `https://maven.artify.monster`  | `ARTIFY_MAVEN_URL=https://maven.artify.monster/`            |
| docker    | the registry host               | `docker login <host>`                                       |
| generic   | any base URL                    | `ARTIFY_REGISTRY_URL`                                       |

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
      registry-url: https://npm.artify.monster
      scope: '@acme'          # optional, for a scoped registry
      token-mode: exchange    # recommended for publishing: outlives the JWT
  - run: npm publish

  # PyPI (twine)
  - uses: ./.github/actions/artify-setup
    with:
      ecosystem: pypi
      registry-url: https://pypi.artify.monster
  - run: twine upload dist/*  # uses TWINE_* env exported by the action

  # Cargo
  - uses: ./.github/actions/artify-setup
    with:
      ecosystem: cargo
      registry-url: https://cargo.artify.monster
  - run: cargo publish --registry artify
```

For a deployment that serves every ecosystem under one base URL instead
(api-gateway's tenant routes, `/t/:tenant/<ecosystem>/*`), pass that base with
`layout: path-prefix`; the action then appends `/npm/`, `/pypi/`, `/cargo/` or
`/maven/`. Set `exchange-url` explicitly in that layout.

## Inputs

| Input          | Required | Default                  | Notes                                                          |
| -------------- | -------- | ------------------------ | -------------------------------------------------------------- |
| `ecosystem`    | yes      | —                        | `npm` \| `pypi` \| `cargo` \| `maven` \| `docker` \| `generic` |
| `registry-url` | yes      | —                        | The ecosystem's host, e.g. `https://npm.artify.monster`        |
| `layout`       | no       | `subdomain`              | `subdomain` \| `path-prefix` (see above)                        |
| `audience`     | no       | `https://artify.monster` | Must match `GITHUB_OIDC_AUDIENCE` in `registry-core`           |
| `scope`        | no       | —                        | npm scope (e.g. `@acme`) for a scoped registry                 |
| `token-mode`   | no       | `direct`                 | `direct` (the JWT) \| `exchange` (opaque token, ADR-0080)       |
| `exchange-url` | no       | `<registry-url>/-/oidc/token` | Override for `layout: path-prefix` or other routing       |

The configuration step lives in `configure.sh`; `test.sh` checks what it writes
for every ecosystem and layout (`just test-artify-setup`, and CI on changes).

## Output

- `token` — the minted OIDC token (also exported as `ARTIFY_TOKEN` and masked).

## How it maps to server-side auth

The token is a standard `Bearer`/Basic credential to the registry. Artify's
shared auth middleware tries GitHub OIDC before API keys for every
credential-presentation style (npm `Bearer`, Cargo raw token, PyPI/Maven
Basic-auth password, NuGet `X-API-Key`), so the same token works across
ecosystems. See ADR-0075 and ADR-0076.
