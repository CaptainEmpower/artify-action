# artify-action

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
   the Artify console's **GitHub & CI** page. Without a binding the registry
   returns 401 (fail closed).

## Referencing it

Pin a full commit SHA, not a branch or tag: the action handles a credential, and
a SHA is the only reference that cannot be moved under you.

```yaml
- uses: CaptainEmpower/artify-action@<commit-sha>
```

## Usage

On artify.monster every ecosystem has its own host and the registry is served at
its root, so `registry-url` is that host (the default `layout: subdomain`):

| Ecosystem | `registry-url`                  | What the action configures                                  |
| --------- | ------------------------------- | ----------------------------------------------------------- |
| npm       | `https://npm.artify.monster`    | `.npmrc`: `<scope>:registry=https://npm.artify.monster/` + auth |
| pypi      | `https://pypi.artify.monster`   | `TWINE_REPOSITORY_URL=https://pypi.artify.monster/legacy/`  |
| cargo     | `https://cargo.artify.monster`  | `$CARGO_HOME/config.toml` (`index`), `$CARGO_HOME/credentials.toml` (`token`, `0600`), and `CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS=cargo:token` |
| maven     | `https://maven.artify.monster`  | `ARTIFY_MAVEN_URL=https://maven.artify.monster/`            |
| docker    | the registry host               | `docker login <host>`                                       |
| generic   | any base URL                    | `ARTIFY_REGISTRY_URL`                                       |
| ansible   | `https://ansible.artify.monster/t/<tenant>` | `ANSIBLE_GALAXY_SERVER_LIST=artify` and that server's URL and token |
| conan     | `https://conan.artify.monster`  | remote `artify`, placed first, and its `CONAN_LOGIN_USERNAME_ARTIFY`, `CONAN_PASSWORD_ARTIFY` |
| conda     | `https://conda.artify.monster`  | `~/.netrc` (`0600`) and `ARTIFY_CONDA_CHANNEL`, for conda, mamba and micromamba |
| go        | `https://go.artify.monster/<tenant>` | `~/.netrc` (`0600`), `GOPROXY=<registry-url>,https://proxy.golang.org,direct`, and `GONOSUMDB` with `go-private` |
| helm      | `https://helm.artify.monster`   | `helm repo add artify`                                      |
| huggingface | `https://huggingface.artify.monster` | `HF_ENDPOINT`, `HF_TOKEN`; needs `token-mode: exchange` |
| nuget     | `https://nuget.artify.monster/t/<tenant>` | source `artify` and its `NuGetPackageSourceCredentials_artify` |
| packagist | `https://packagist.artify.monster` | **Refused for now**: its registry takes only API keys (see below) |
| rhub      | `https://rhub.artify.monster`   | `ARTIFY_RHUB_URL`, `ARTIFY_RHUB_TOKEN`                      |
| rubygems  | `https://rubygems.artify.monster` | `RUBYGEMS_HOST`, the host's key in `~/.gem/credentials` (`0600`; or in `~/.local/share/gem/credentials` when gem uses that), and Bundler's `BUNDLE_RUBYGEMS__ARTIFY__MONSTER` |
| terraform | `https://terraform.artify.monster` | `TF_TOKEN_terraform_artify_monster`, for Terraform 1.2 and later and OpenTofu; no path in the URL, and no `layout: path-prefix` |
| cocoapods | `https://cocoapods.artify.monster` | `ARTIFY_COCOAPODS_URL`                                   |
| agent     | `https://agents.artify.monster/t/<tenant>` | `ARTIFY_AGENT_URL`                               |

For `npm`, "`~/.npmrc`" is the file that `NPM_CONFIG_USERCONFIG` names when it is
set, as `actions/setup-node` does with its `registry-url`.

For `go` and `conda`, "`~/.netrc`" is the file you already have: `$NETRC`, or
`~/_netrc` when only that exists. With both on Windows, `go` uses `~/_netrc` and
`conda` `~/.netrc`. The action exports `NETRC` where the client would not find the
file by itself.

`conan`, `docker`, `helm` and `nuget` (`dotnet`) run the client, so install it in
an earlier step. Nothing else is needed on the runner: the action is JavaScript
that runs in the runner's own Node, on Linux, macOS and Windows, and in
containers without a shell such as bash.

```yaml
permissions:
  id-token: write   # required to mint the OIDC token
  contents: read

steps:
  - uses: actions/checkout@v4

  # npm
  - uses: CaptainEmpower/artify-action@<commit-sha>
    with:
      ecosystem: npm
      registry-url: https://npm.artify.monster
      scope: '@acme'          # optional, for a scoped registry
      token-mode: exchange    # recommended for publishing: outlives the JWT
  - run: npm publish

  # PyPI (twine)
  - uses: CaptainEmpower/artify-action@<commit-sha>
    with:
      ecosystem: pypi
      registry-url: https://pypi.artify.monster
  - run: twine upload dist/*  # uses TWINE_* env exported by the action

  # Cargo
  - uses: CaptainEmpower/artify-action@<commit-sha>
    with:
      ecosystem: cargo
      registry-url: https://cargo.artify.monster
  - run: cargo publish --registry artify
```

### The other registries

After the action has run with the ecosystem and `registry-url` of the table:

```yaml
  # Ansible. `artify` is the only server, so a public collection cannot replace
  # yours; turn on the Galaxy mirror in Artify for public collections. Public
  # roles need `--server https://galaxy.ansible.com`.
  - run: ansible-galaxy collection install acme.base
  - run: ansible-galaxy collection publish acme-base-1.0.0.tar.gz

  # Conan (`profile detect` is for a runner that has no default profile yet)
  - run: conan profile detect --exist-ok
  - run: conan install . --build=missing
  - run: conan upload my-pkg/1.0.0 -r artify --confirm

  # Conda (or mamba, micromamba)
  - run: conda install -y -c "$ARTIFY_CONDA_CHANNEL" my-pkg
  - run: curl -fsS --netrc-file "${NETRC:-$HOME/.netrc}" -F package=@my-pkg-1.0.0-0.conda "$ARTIFY_CONDA_CHANNEL/upload"

  # Go. Name your private modules in the input `go-private`, e.g.
  # `go-private: example.com/acme/*`: go otherwise asks the public checksum
  # database for them, which gives it their names and fails.
  - run: go mod download

  # Helm
  - run: helm install my-release artify/my-chart
  - run: |
      printf 'Authorization: Bearer %s\n' "$ARTIFY_TOKEN" |
        curl -fsS -H @- -F chart=@my-chart-1.0.0.tgz https://helm.artify.monster/api/charts

  # Hugging Face. Every request of the job then goes to Artify, which has no copy
  # of the public models. For one of those, set `HF_ENDPOINT: https://huggingface.co`
  # and an empty `HF_TOKEN` on the step.
  - run: hf download acme/my-model

  # NuGet. Map your packages to `artify` in nuget.config first (see below).
  - run: dotnet restore
  - run: dotnet nuget push out/*.nupkg --source artify

  # R, which has no setting for a credential
  - shell: Rscript {0}
    run: |
      install.packages("mypkg", repos = Sys.getenv("ARTIFY_RHUB_URL"),
        headers = c(Authorization = paste("Bearer", Sys.getenv("ARTIFY_RHUB_TOKEN"))))

  # RubyGems: the Gemfile has `source "https://rubygems.artify.monster"`.
  # Always push with --host: a gemspec's `allowed_push_host` otherwise decides
  # where the gem goes, and with --host gem refuses one that names another host.
  - run: bundle install
  - run: gem push my-gem-1.0.0.gem --host "$RUBYGEMS_HOST"

  # Terraform, OpenTofu: source = "terraform.artify.monster/<namespace>/<name>/<provider>"
  - run: terraform init
```

`cocoapods` and `agent` are HTTP only: send `Authorization: Bearer $ARTIFY_TOKEN`
to `$ARTIFY_COCOAPODS_URL` or `$ARTIFY_AGENT_URL`. The registry has no index that
`pod install` can read, so `pod` itself cannot use it.

**NuGet** has no order of sources. If nuget.org is a source as well, a public
package with the name of yours and a higher version can be installed instead.
Package source mapping in `nuget.config` prevents that:

```xml
<packageSourceMapping>
  <packageSource key="artify"><package pattern="Acme.*" /></packageSource>
  <packageSource key="nuget.org"><package pattern="*" /></packageSource>
</packageSourceMapping>
```

When the repository has a `nuget.config`, `dotnet` adds the source to that file,
so the checkout has a change. To avoid it, list a source named `artify` there
yourself and use `export: token-only`.

**Composer:** the packagist registry doesn't take GitHub OIDC tokens or exchanged
ones yet, so the action refuses `packagist`. Until it does, use an Artify API key
in `COMPOSER_AUTH`.

### Install with a read-only token, publish with a step-local one

A job that only installs needs no more than `packages:read`, so ask for that:
the exchange may only narrow what the binding grants.

```yaml
  - uses: CaptainEmpower/artify-action@<commit-sha>
    with:
      ecosystem: cargo
      registry-url: https://cargo.artify.monster
      cargo-registry-name: artify-default   # match `registry =` in your manifests
      token-mode: exchange
      scopes: packages:read
```

For publishing, `export: false` writes nothing to `$GITHUB_ENV` or client
config, so the publish token is not in any step's environment by default. It is
only a step output, and the step below is the one that names it:

```yaml
  - id: publish-token
    uses: CaptainEmpower/artify-action@<commit-sha>
    with:
      ecosystem: cargo
      registry-url: https://cargo.artify.monster
      token-mode: exchange
      scopes: packages:write
      ttl-seconds: '600'
      export: false
  - run: cargo publish --registry artify-default
    env:
      CARGO_REGISTRIES_ARTIFY_DEFAULT_TOKEN: ${{ steps.publish-token.outputs.token }}
      CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS: cargo:token
```

With `export: false` the action configures no client, so the registry's index
must come from the repository's own `.cargo/config.toml` (or
`CARGO_REGISTRIES_<NAME>_INDEX`). This is not isolation between steps: any
later step in the job that names `steps.<id>.outputs.token` can read the token,
and so can a step that is handed it. What `export: false` removes is the token
being in every step's environment, and in package scripts, by default.

### Keep your own client config and take just the token

`export: false` hands back only the `token` output, so a job that wants the
credential configured for later steps has to wire it up itself. `export: token-only`
does that for you: it writes only the credential (`$CARGO_HOME/credentials.toml`
plus the static `CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS` for cargo; `~/.netrc`
for go and conda, and `GONOSUMDB` with `go-private`; `~/.gem/credentials` for rubygems; env vars for the others), writes no client config file (`config.toml`), runs no CLI
login, and does not export the generic `ARTIFY_TOKEN`.

Use it when the repository owns its client config. A cargo workspace that
Dependabot must also resolve is the usual case: Dependabot does not run actions,
so `[registries.<name>]` has to be committed to `.cargo/config.toml`, and a
second table written into `$CARGO_HOME/config.toml` would be a second source of
truth for the index URL.

For `cargo`, the rotating OIDC token is written to
`${CARGO_HOME:-$HOME/.cargo}/credentials.toml` (or legacy
`$CARGO_HOME/credentials` if already present, matching Cargo's lookup order;
`0600`, idempotently updating only `[registries.<name>]`) rather than exported
as `CARGO_REGISTRIES_<NAME>_TOKEN` in `$GITHUB_ENV`. `Swatinem/rust-cache`
hashes the value of every `CARGO*` environment variable into its cache key, so
putting a per-run token in `$GITHUB_ENV` makes every CI run a cache miss. Cargo
reads `credentials.toml` natively via `cargo:token`, `Swatinem/rust-cache` does
not cache or hash `credentials.toml`, and a later publish step's step-local
`CARGO_REGISTRIES_<NAME>_TOKEN` environment variable still overrides
`credentials.toml`. Non-Cargo steps that need the raw token (such as
`docker buildx --secret` or `curl`) should read `steps.<id>.outputs.token`.

> **On-disk lifecycle note:** because this is a composite action (no `post`
> hook), `$CARGO_HOME/credentials.toml` (and `~/.npmrc`, `~/.netrc`, `~/.gem/credentials`, or the files used in their place, Docker or Helm config)
> remains on disk until the runner exits or the token expires. Never cache
> `$CARGO_HOME` / `~/.cargo` wholesale with `actions/cache` (use
> `Swatinem/rust-cache`, which excludes `credentials.toml`), and on
> non-ephemeral self-hosted runners remove `$CARGO_HOME/credentials.toml` in an
> `if: always()` teardown step.

```yaml
  # .cargo/config.toml in the repository already has:
  #   [registries.captain]
  #   index = "sparse+https://cargo.artify.monster/t/captain/"
  #   credential-provider = "cargo:token"
  - uses: CaptainEmpower/artify-action@<commit-sha>
    with:
      ecosystem: cargo
      registry-url: https://cargo.artify.monster/t/captain
      cargo-registry-name: captain
      token-mode: exchange
      scopes: packages:read
      export: token-only
  - run: cargo fetch  # reads [registries.captain] token from $CARGO_HOME/credentials.toml
```

`ARTIFY_TOKEN` is withheld for every ecosystem, not just the ones whose rows
below mention it: the action appends it only when `export` is the literal
`true`. Per ecosystem, `token-only` otherwise means:

| Ecosystem | With `token-only`                                                        |
| --------- | ------------------------------------------------------------------------ |
| `cargo`   | `[registries.<name>]` token in `$CARGO_HOME/credentials.toml` (`0600`) and `CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS=cargo:token`; no `config.toml` entry and no `CARGO_REGISTRIES_*_TOKEN` in `$GITHUB_ENV` |
| `pypi`    | `TWINE_*` unchanged — already all environment; `ARTIFY_TOKEN` is not exported |
| `maven`   | `ARTIFY_MAVEN_*` unchanged — already all environment; `ARTIFY_TOKEN` is not exported |
| `npm`     | **Refused** — the credential lives inside `~/.npmrc` alongside registry config |
| `go`      | `~/.netrc`, and `GONOSUMDB` with `go-private`; no `GOPROXY`              |
| `conan`   | `CONAN_*_ARTIFY` only; no remote, so yours has to be named `artify`      |
| `nuget`   | `NuGetPackageSourceCredentials_artify` only; no source, so yours has to be named `artify` |
| `ansible` | `ANSIBLE_GALAXY_SERVER_*` unchanged — already all environment            |
| `conda`   | `~/.netrc` and `ARTIFY_CONDA_CHANNEL` unchanged — no conda config is ever written |
| `huggingface` | `HF_*` unchanged — already all environment                           |
| `packagist` | **Refused for now** in every mode                                      |
| `rhub`    | `ARTIFY_RHUB_*` unchanged — already all environment                      |
| `rubygems` | Unchanged — no client config is ever written                             |
| `terraform` | `TF_TOKEN_*` unchanged — already all environment                       |
| `docker`  | **Refused** — the credential is a CLI login                               |
| `helm`    | **Refused** — the credential lives in Helm's `repositories.yaml` beside the repository |
| `agent`   | **Refused** — as `generic`                                               |
| `cocoapods` | **Refused** — as `generic`                                             |
| `generic` | **Refused** — its only credential is `ARTIFY_TOKEN`, which this mode withholds |

The refusals fail the step rather than exporting nothing, so a workflow
cannot look configured and then 401 at the registry. For those, use
`export: false` and write the credential yourself from the `token` output.

`token-only` is about avoiding client config duplication, not about
isolation: the credentials it writes or exports are visible to every later step
in the job, exactly as with `export: true`. What it removes is the client config
the action would otherwise write (and the generic `ARTIFY_TOKEN`).

For a deployment that serves every ecosystem under one base URL instead
(tenant routes such as `/t/<tenant>/<ecosystem>/*`), pass that base with
`layout: path-prefix`; the action then appends `/npm/`, `/pypi/` and so on (not for `terraform`, which can't use a path). Set `exchange-url` explicitly in that layout.

## Inputs

| Input          | Required | Default                  | Notes                                                          |
| -------------- | -------- | ------------------------ | -------------------------------------------------------------- |
| `ecosystem`    | yes      | —                        | One from the table under [Usage](#usage)                       |
| `registry-url` | yes      | —                        | The ecosystem's host, e.g. `https://npm.artify.monster`; `ansible` and `go` need the tenant in it, `terraform` takes no path |
| `layout`       | no       | `subdomain`              | `subdomain` \| `path-prefix` (see above)                        |
| `audience`     | no       | `https://artify.monster` | Must match the audience the registry accepts                   |
| `scope`        | no       | —                        | npm scope (e.g. `@acme`) for a scoped registry                 |
| `token-mode`   | no       | `direct`                 | `direct` (the JWT) \| `exchange` (opaque registry token); `huggingface` needs `exchange` |
| `exchange-url` | no       | `/-/oidc/token` on the host of `registry-url` | Override for `layout: path-prefix` or other routing       |
| `scopes`       | no       | — (binding's full grant) | Exchange only. Comma- or space-separated, e.g. `packages:read` |
| `ttl-seconds`  | no       | — (server default)       | Exchange only. A positive whole number of seconds with no leading zero; the server may cap it |
| `export`       | no       | `true`                   | `false`: no `$GITHUB_ENV` or client config, `token` output only; `token-only`: credential only (`credentials.toml` for cargo, `~/.netrc` for go and conda, `GONOSUMDB` with `go-private`, `~/.gem/credentials` for rubygems, env vars for the others), no client config (see above) |
| `cargo-registry-name` | no | `artify`               | `[registries.<name>]` in `$CARGO_HOME/config.toml` and `$CARGO_HOME/credentials.toml` |
| `go-private`   | no       | —                        | Your private Go modules, separated by commas or spaces, e.g. `github.com/acme/*`. Added to what go already keeps from the public checksum database. If `go env -w` sets that, install go before this step |

`scopes` or `ttl-seconds` with `token-mode: direct` is an error: the OIDC JWT
cannot be narrowed, so a request for less must not quietly get more.

The configuration step lives in `configure.mjs`. The token inputs (`token-mode`,
`scopes`, `ttl-seconds`, `export`) are validated in `request.mjs` before anything
is minted; client inputs such as `cargo-registry-name` are checked by
`configure.mjs`, which runs when `export` is true or `token-only`. With
`export: false` the action configures no client, so those inputs are neither
used nor checked. `artify-setup.test.mjs` checks what each one writes for every ecosystem, layout
and token input (`just test`, and CI on every push and pull request).

## Attach an SBOM after publishing

`artify-action/attest` generates an SBOM and attaches it to the version you just
published. It is one more step, **after** the publish step, because the store
looks the version up in the registry.

Artify can scan stored SBOMs for known vulnerabilities and notify your
organization's owners and admins. That is off until one of them turns it on in the
console, under **Settings → Vulnerability scanning**. The SBOM is stored either way.

```yaml
permissions:
  id-token: write
  contents: read

steps:
  - uses: actions/checkout@v4
  - uses: CaptainEmpower/artify-action@<commit-sha>
    with:
      ecosystem: npm
      registry-url: https://npm.artify.monster/t/acme
      scope: '@acme'
      token-mode: exchange
  - run: npm publish
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: npm
      tenant: acme            # the same one as in registry-url
```

It uses the `ARTIFY_TOKEN` the first step exports. If that step has
`export: false` or `token-only`, pass its output:
`token: ${{ steps.<id>.outputs.token }}`. The token needs `packages:write` and
must still be valid after the publish (a step that only attaches can use
`attestations:write` instead); raise `ttl-seconds` if publishing is slow.

In a pnpm workspace, publish with `pnpm publish --no-git-checks` instead of
`npm publish`: npm uploads `workspace:` dependency ranges as they are, and nobody
can install the result.

For a cargo workspace, name the crates you published. One step covers them all:

```yaml
  - run: cargo publish --registry artify -p acme-core -p acme-cli
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: cargo
      tenant: acme
      packages: acme-core acme-cli
```

That reads this checkout's `Cargo.lock`, so it has to run right after the publish.
For a workflow that skips versions already in the registry, or a repository that
commits no `Cargo.lock`, set `from-published-crate`:

```yaml
      packages: acme-core acme-cli      # every crate the workflow may publish
      from-published-crate: 'true'      # the token needs packages:read as well
```

The step then downloads each crate from the registry, checks it against the
index, and generates the SBOM from the `Cargo.lock` the crate was published with.
Run the workflow again to attach what is missing, also from a later commit, as
long as the crate still has that version there: names and versions come from the
checkout. The same crate gives the same SBOM, so nothing is attached twice. A
crate that is yanked, or whose version is not in the registry, is skipped with a
warning. One that was published without a `Cargo.lock` (a library packaged by
cargo before 1.84, or with `--exclude-lockfile`) is a failure: nothing records
its versions. Let the step run after a failed publish too
(`if: ${{ !cancelled() }}`), and the crates uploaded before the failure get
theirs.

For npm and Python, one step covers one package: point `working-directory` at it,
and use one step per package in a monorepo.

A Python package needs a lockfile (`uv.lock`, `poetry.lock`, `pdm.lock`,
`Pipfile.lock` or `pylock.toml`), and its name and version in `pyproject.toml`:

```yaml
  - run: uv build && uvx twine upload dist/*   # uv publish ignores TWINE_*, and would go to pypi.org
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: pypi
      tenant: acme
```

The SBOM is about every file that the version has when it is attached, so put
this step after the last upload. Passwords and queries in the URLs of a lockfile
are left out of it. If the build sets the version (`dynamic`), or
`pyproject.toml` has no name and version, pass your own SBOM as `sbom-files`.

A project with more than one of these lockfiles has to say which one counts, with
`lockfile`. So does one that has only a requirements file, because such a file is
often a list of tools:

```yaml
      lockfile: requirements.txt
```

It has to pin every package that gets installed, also indirectly
(`name==version` on each line), as `pip-compile`, `uv pip compile` and
`pip freeze` write it. A range fails the SBOM. Signing and VEX documents are for
npm and cargo only.

| Input | Default | Notes |
| --- | --- | --- |
| `ecosystem` | required | `npm`, `cargo` or `pypi`. Any other fails the step |
| `tenant` | required | The `<tenant>` of your registry URL, `/t/<tenant>` |
| `token` | `ARTIFY_TOKEN` | Credential with `packages:write` or `attestations:write` |
| `working-directory` | `.` | Directory of the published `package.json`, `Cargo.toml` or `pyproject.toml` |
| `packages` | the crate in `working-directory`, or the only publishable one | cargo only: published crates, separated by spaces, commas or newlines |
| `from-published-crate` | `false` | cargo only: `true` generates each SBOM from the crate in the registry, with the `Cargo.lock` it was published with, and skips versions that are not there |
| `sbom` | `true` | `false` attaches no SBOM |
| `sbom-file` | — | Attach your own CycloneDX 1.5/1.6 or SPDX 2.3/3.0 JSON instead of generating one |
| `sbom-files` | — | Attach SBOMs made elsewhere to versions already published (see below) |
| `lockfile` | the project's only one | pypi only: the lockfile to generate the SBOM from. Needed for a requirements file |
| `provenance-bundle` | — | Attach a Sigstore bundle (see below) |
| `sign-provenance-files` | — | The published files: signs provenance for them and attaches it (see below) |
| `vex-files` | — | Attach OpenVEX documents: one file or directory per line (see below) |
| `sign-vex` | `false` | `true` signs the `vex-files` (see below) |
| `sigstore-instance` | by visibility | `sigchain` or `public`: who signs (see [below](#who-signs-sigstore-instance)) |
| `sigchain-ca-url`, `sigchain-tsa-url` | — | Sign with another sigchain instance than production's |
| `registry-url` | `https://<ecosystem>.artify.monster/t/<tenant>` | `sign-vex`, `sign-provenance-files` and `from-published-crate` only: where to look up the packages |
| `read-back` | `false` | `true` also requires each document in the store's own list afterwards. The token needs `packages:read` too |
| `dry-run` | `false` | `true` only checks: signs and attaches nothing, and needs no token (see below) |
| `on-failure` | `warn` | `fail` fails the step when something is not attached |
| `attestations-url` | `https://attestations.artify.monster` | The store |

Output `attached` is `true` when everything asked for is attached.

**When it fails.** The package is already published and cannot be published
again, so by default a failed SBOM or attach is a warning and the job stays
green. Set `on-failure: fail` to fail the job. Mistakes in the inputs, such as an
unsupported ecosystem or a missing token, always fail it. Rate limits (429),
server errors (5xx) and dropped connections are retried, up to four attempts, with
the token exchange's delays. A document counts as attached only when the store
confirms that it is indexed, because an unindexed SBOM is not scanned. The same
commit gives the same SBOM, so running the step again adds nothing.

**What is in the SBOM.** CycloneDX JSON, production dependencies only:

| Lockfile | Generator | Notes |
| --- | --- | --- |
| `package-lock.json`, `npm-shrinkwrap.json` | npm's own `npm sbom` | |
| `pnpm-lock.yaml` | pnpm's own `pnpm sbom` | includes the workspace packages yours depends on |
| `Cargo.lock` | `cargo-cyclonedx` | dependencies for every platform. Build dependencies are listed with scope `excluded`. Default features. Linux and macOS runners |
| `uv.lock` | `uv export` | dependencies for every platform and Python version, without extras. Read offline. A workspace package yours depends on is listed without a package URL. Linux and macOS runners |
| `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `pylock.toml` | this action | production dependencies, without extras and development groups. One from git, a URL or a path is listed without a package URL. A `pylock.toml` covers the platforms it was made for. PDM's and pip's files do not always say which index a package is from |
| a requirements file | this action | what the file and those it includes with `-r` list. Without hashes, or without a requirement that `pyproject.toml` has for some platforms, the list may not be whole: the SBOM marks it as unknown, and the step warns |

A Python lockfile that is behind `pyproject.toml` fails the SBOM: when it lacks a
required package, or has it at a version that the range there does not allow. For
a requirement with a marker (`; sys_platform == "win32"`) the step only warns.

An npm package that declares no dependencies of any kind needs no lockfile.

For yarn, bun, Windows runners with pnpm, cargo or uv, or a package built in a
directory the lockfile does not know (`dist/`), pass `sbom-file`.

**What the generator can see.** The generators are pinned to a version and a hash
in [`attest/tools.js`](attest/tools.js) and run no install scripts. They get an
allow-listed environment without the token, an empty `HOME`, and for cargo a
`CARGO_HOME` without `credentials.toml`. `cargo fetch` runs before that with the
job's own environment, to download private dependencies. This keeps the token
from being handed over; it is not a sandbox, and a generator runs as the same user.

### SBOMs for versions already published

`sbom-files` attaches CycloneDX 1.5 or 1.6 JSON files that you made elsewhere, for
example to give older versions one. List a file, or a directory of `*.cdx.json`
files, per line. Each goes to the version that its own `metadata.component`
names, so no package has to be checked out:

```yaml
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: cargo
      tenant: acme
      sbom-files: sboms
      read-back: 'true'
      on-failure: fail
```

Every file is checked first. If one is not such a document, is over 25 MiB, names
no exact version, or names the same version as another, none is attached. An empty
directory is a problem too. This input goes alone: not with `packages`,
`provenance-bundle`, `sign-provenance-files` or `vex-files`.

### Build provenance (opt-in)

Provenance says which repository, commit, workflow and run built a package. There
are two ways to sign it; each needs `id-token: write`:

| | `sign-provenance-files` | `provenance-bundle` |
| --- | --- | --- |
| Signs with | sigchain or public Sigstore, in this step | GitHub, in `actions/attest-build-provenance` before it |
| Private repository | with sigchain, which publishes nothing (not in service yet) | needs GitHub Enterprise Cloud, and stays private |

#### Who signs: `sigstore-instance`

| | `sigchain` | `public` |
| --- | --- | --- |
| Default for | private and internal repositories | public repositories |
| Is | Artify's private Sigstore instance | [sigstore.dev](https://www.sigstore.dev) |
| Publishes | nothing | the repository's name and more, **for good** (below) |
| Signs for | repositories bound to an Artify tenant | anyone |

- **sigchain is not in service yet.** Until it is, a private repository that asks for
  a signature fails, in a dry run too. Attach the SBOM alone.
- **A private repository never goes to public Sigstore by itself**, also not when
  sigchain cannot be reached. Setting `sigstore-instance: public` is the only way.
- A repository whose visibility is not known counts as private. Before it signs in
  public, the step also checks what GitHub says in the job's own OIDC token.
- sigchain gets two OIDC tokens, one for its certificate authority and one for its
  timestamp authority. Neither
  gets the statement: the second one gets a hash of its signature.
- To sign with another instance of it, set `sigchain-ca-url` and `sigchain-tsa-url`.

#### Sign the files you published

> **With `sigstore-instance: public` this is public and permanent, also for a private repository.** What Sigstore
> gets and publishes is the same as for [signed VEX documents](#sign-them-opt-in):
> it publishes the repository's name, owner and visibility, the workflow, branch,
> commit and run, the event, the runner's type, and the name of the job's
> deployment environment if it has one. It is sent the packages' names and
> versions too, and publishes only hashes of those.

Name the files that this job built and published, in the job that did so:

```yaml
  - run: cargo publish --registry artify -p acme-core -p acme-cli
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: cargo
      tenant: acme
      packages: acme-core acme-cli
      sign-provenance-files: target/package
```

- List a file, or a directory, per line. For cargo, `target/package` is enough:
  the step also looks in its `tmp-crate`, where recent versions of `cargo publish`
  leave the files. For npm, name the tarball that you packed and published. The
  names must be those that `cargo` and `npm pack` give, such as `acme-ui-1.2.0.tgz`.
- **It signs only what it has.** A version is signed for when the registry serves
  exactly the bytes of the job's file. A package for which that fails is reported
  as `on-failure` says, and the others are still signed.
- **One signature for all packages of the step**, so one public log entry.
- **Running it again signs nothing new** for a version that already has verified
  provenance from a workflow of the same repository.
  Provenance that Artify could not verify does not count, so another is signed.
- **The checkout must be at the run's own commit**, because the statement names
  that one. If the job checked out another, or the package is in a git submodule,
  nothing is signed.
- Do not use it for versions published earlier or elsewhere: the statement would
  say that this run built them.
- **It cannot release a version that a publish rule holds**, such as a signature
  policy that asks for this provenance: the registry does not list the version
  yet, so there is nothing to compare the file with. Use `provenance-bundle` there.
- The token needs `packages:read` too. The step reaches the same hosts, and runs on
  the same systems, as for signing VEX documents.

#### Sign with GitHub

Sign the published bytes with `actions/attest-build-provenance` and pass the
bundle. Know this first:

- GitHub offers artifact attestations in private and internal repositories only
  on GitHub Enterprise Cloud. Public repositories have them on every current plan.
- In a public repository the signature goes to a public, permanent
  transparency log, with the repository's and workflow's identity.

A bundle counts as attached only when Artify **verified its signature**. One it
could not verify is stored all the same, and reported as `on-failure` says.

The job also needs `attestations: write`. Attest **the exact file that was
uploaded**, or the store answers `422 subject_mismatch`:

- **npm / pnpm:** the tarball. Pack it first, then publish that file, not the
  directory: publishing the directory packs again and can give other bytes.
- **cargo:** the `.crate` files that `cargo publish` leaves under `target/package`.
  Attest them after publishing; do not package a second copy.

For npm:

```yaml
  - id: pack
    run: |
      mkdir "$RUNNER_TEMP/pack"
      npm pack --pack-destination "$RUNNER_TEMP/pack"
      tarball=$(ls "$RUNNER_TEMP"/pack/*.tgz)
      echo "tarball=$tarball" >> "$GITHUB_OUTPUT"
  - run: npm publish "$TARBALL"
    env:
      TARBALL: ${{ steps.pack.outputs.tarball }}
  - id: provenance
    uses: actions/attest-build-provenance@<commit-sha>
    with:
      subject-path: ${{ steps.pack.outputs.tarball }}
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: npm
      tenant: acme
      provenance-bundle: ${{ steps.provenance.outputs.bundle-path }}
```

In a pnpm workspace, use `pnpm pack` and `pnpm publish --no-git-checks` there.

For cargo, collect the files first. Where under `target/package` they are depends
on the cargo version: recent ones use `target/package/tmp-crate`.

```yaml
  - run: cargo publish --registry artify -p acme-core -p acme-cli
  - run: |
      mkdir "$RUNNER_TEMP/crates"
      find target/package -name '*.crate' -not -path '*/tmp-registry/*' -exec cp {} "$RUNNER_TEMP/crates" \;
      ls "$RUNNER_TEMP"/crates/*.crate    # fails if there are none
  - id: provenance
    uses: actions/attest-build-provenance@<commit-sha>
    with:
      subject-path: ${{ runner.temp }}/crates/*.crate
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: cargo
      tenant: acme
      packages: acme-core acme-cli
      provenance-bundle: ${{ steps.provenance.outputs.bundle-path }}
```

The one bundle names every crate, and the step attaches it to each one in
`packages`. If you restore `target` from a cache, delete `target/package` before
publishing, so that crates of earlier versions are not signed again.

### VEX: say why a finding does not apply (opt-in)

An [OpenVEX](https://github.com/openvex/spec) 0.2.0 document says whether a
vulnerability in a dependency affects your package, and why. Artify shows it
beside the finding. It hides nothing: the finding still counts and is still emailed.

Keep the documents in the repository, reviewed like code. Most advisories appear
after a release, so attach them when they change. Used alone, the step sends each
document to every published version it names in that `ecosystem`, and needs no
package in the checkout. Use one step per ecosystem:

```yaml
on:
  push:
    branches: [main]
    paths: ['.github/vex/**']
# ...
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: cargo
      tenant: acme
      sbom: 'false'
      vex-files: .github/vex     # every *.openvex.json in it
      on-failure: fail
```

You can also set `vex-files` on the step after publishing, beside its SBOM or
provenance. It then attaches only the documents that name the version just
published, and only to that version. With `sbom: 'false'` and no
provenance it works as above, whatever is in the checkout.

- **It never writes a statement**, and never carries one over to a new version.
  When it generates or is given an SBOM, it warns if the new version still
  contains a component that a document calls harmless for another version.
- **Every document is checked before any is sent.** Each product is
  `pkg:npm/<name>@<version>` or `pkg:cargo/<name>@<version>`, and names the
  affected component, with its exact version, in `subcomponents`. Without that, a
  statement would cover everything the package contains. `not_affected` needs one
  of OpenVEX's justifications and an `impact_statement`; `affected` needs an
  `action_statement`.
- **To correct a document**, edit it and raise its `version` and `timestamp`.
  Artify cannot remove one. If a claim proves false, do not delete it: change its
  status to `affected` or `under_investigation`, without the justification and
  `impact_statement`, and attach it again.
- The documents are attached **unsigned** by default, so Artify names no verified signer.

#### Check them on a pull request

With `dry-run: 'true'` the step makes the same checks, lists the versions each
document would go to, and stops. It needs no token and no `id-token: write`, and a
document it refuses fails the job, whatever `on-failure` says:

```yaml
on: pull_request
# ...
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: cargo
      tenant: acme
      sbom: 'false'
      vex-files: .github/vex
      dry-run: 'true'
```

It does not ask the registry whether those versions exist. It works with an SBOM
or provenance too: the SBOM is generated, and not attached.

#### Sign them (opt-in)

With `sign-vex: 'true'`, Artify shows the workflow that signed the document. The
step signs with the job's GitHub identity, so there is no key to keep.
[`sigstore-instance`](#who-signs-sigstore-instance) says who signs: sigchain for a
private repository, public Sigstore for a public one.

> **With `sigstore-instance: public` this is public and permanent, also for a private repository.** Sigstore's
> logs publish the certificate: the repository's name, owner and visibility, the
> workflow, branch, commit and the run's URL, the event, the runner's type, and the
> name of the job's deployment environment if it has one. The
> [full list](https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md) also has
> numeric ids and the subject of the job's OIDC token.
>
> **The whole document is also sent to Sigstore** (`rekor.sigstore.dev`), with the
> names, versions and digests of the packages. The log publishes only hashes of
> it. Anyone who has a package's digest can find the entry by it.

```yaml
permissions:
  id-token: write
  contents: read

steps:
  - uses: actions/checkout@v4
  - id: artify
    uses: CaptainEmpower/artify-action@<commit-sha>
    with:
      ecosystem: cargo
      registry-url: https://cargo.artify.monster/t/acme
      token-mode: exchange
      scopes: packages:read attestations:write   # signing also reads
      export: 'false'
  - uses: CaptainEmpower/artify-action/attest@<commit-sha>
    with:
      ecosystem: cargo
      tenant: acme
      token: ${{ steps.artify.outputs.token }}
      sbom: 'false'
      vex-files: .github/vex
      sign-vex: 'true'
      on-failure: fail
```

- **One signature per document**, whatever number of versions it names, and only
  after every one of them was found in the registry and the store said that it
  takes attachments to it from this token. A crate must be named as published.
- **Running it again signs nothing new.** A version that already has the same
  document, signed by a workflow of the same repository, is left as it is. If
  Artify could not verify that signature, the step reports it and does not sign
  again. Only when a signature was made and could not be delivered, such as when
  the store went down in between, does the next run make another.
- **A version held by a publish rule** is not in the registry yet, so its
  document is reported as not signed. Run the step again once it is released.
- **It never falls back to unsigned.** A document that could not be signed, or
  whose signature Artify did not verify, is reported as `on-failure` says.
- Artify names whichever workflow and branch ran, so run it from your default
  branch only. Unsigned copies attached earlier stay beside the signed one.
- The job must reach `github.com` and `release-assets.githubusercontent.com` (the
  pinned `cosign`), `fulcio.sigstore.dev`,
  `rekor.sigstore.dev` and `tuf-repo-cdn.sigstore.dev`. Linux and macOS runners.

## Output

- `token`: the credential (the opaque token in exchange mode, else the OIDC JWT),
  masked. Also exported as `ARTIFY_TOKEN` when `export` is `true`. In exchange
  mode the JWT itself is never exported.

## How it maps to server-side auth

The token is a standard `Bearer`/Basic credential to the registry. Artify's
shared auth middleware tries GitHub OIDC before API keys for every
credential-presentation style (npm `Bearer`, Cargo raw token, PyPI/Maven
Basic-auth password, NuGet `X-API-Key`), so the same token works across
ecosystems.

## Exchange contract

With `token-mode: exchange` the action calls the registry's token endpoint
(`/-/oidc/token` on the host of `registry-url` by default, or `exchange-url`):

- **Request:** `POST`, `Authorization: Bearer <GitHub OIDC JWT>`,
  `Content-Type: application/json`, body `{"scopes": [...], "ttl_seconds": N}`.
  Both fields are optional and sent only when the matching input is set; `{}`
  asks for the binding's full grant at the server's default lifetime.
- **Response:** `2xx` with `{"token": "...", "scopes": [...], "expires_in": N, "expires_at": "..."}`.
  `token` is required; `scopes` and `expires_at` are only logged.
- **Rate limit:** a `429` (Artify limits exchanges per tenant, so several jobs
  starting together can trip it), a `502`/`503`/`504`, and a request that got no
  answer at all (DNS, a reset connection) are retried, up to four attempts in
  all, after the delay the server names (`Retry-After` in seconds, else the
  body's `error.retryAfter`, else 10 s; capped at 60 s) plus a jitter of up to a
  quarter of that delay, and at least up to 5 s, so jobs refused together do not
  come back together. Each wait is logged as a warning. Any other status, including a `401`/`403` from a missing or narrower
  trust binding, fails the step at once with the server's message.

The registry decides what is granted: requested scopes can only narrow the trust
binding, and the lifetime may be capped. A change to this contract on the
registry side needs a matching release of this action.

## Development

```bash
just test   # or: node --test artify-setup.test.mjs exchange.test.js attest.test.js
```

The tests need only Node. `artify-setup.test.mjs` checks the exchange body
`request.mjs` builds and the files and environment `configure.mjs` writes, for
every ecosystem, layout and token input. `exchange.test.js` drives
`exchange.js` (the exchange and its retry) against a scripted registry with no
network and no real waiting. `attest.test.js` tests the attest
action, VEX documents included, with stand-in generators and a scripted store. CI's `platforms` job runs the root
action on Linux, macOS, Windows and in a container without bash. Its `smoke` and
`attest-smoke` jobs run the two actions themselves (`uses: ./`, `uses: ./attest`)
against `testdata/smoke-server.js`, a local stub that refuses once with a `429`;
`attest-smoke` uses the real, pinned generators. `sign-smoke` runs `sign-vex`
up to the signature, in a job that has no identity to sign with.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your choice.
