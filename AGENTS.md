# AGENTS.md

Guidance for AI coding agents (and humans) working in this repository.

## Project

`ueberauth_authify` is an Ueberauth strategy for
[Authify](https://github.com/authify/authify), a self-hosted, multi-tenant
OIDC identity provider. It is the Elixir sibling of the Ruby
[`omniauth-authify`](https://github.com/authify/omniauth-authify) gem; that
gem is the behavioral spec, and feature parity with it is the goal.

## Toolchain

- Elixir 1.20.4 / Erlang 29.0.5, pinned via asdf (`.tool-versions`).
- The library supports `elixir: "~> 1.16"` (required by locked `joken`
  2.7.0 and the dependency security floors; ueberauth's own floor is 1.14)
  even though we develop on 1.20.

## Commands

- `mix precommit` — the gate: compile with `--warnings-as-errors`, unlock
  unused deps, check formatting, run tests, `credo --strict`. Run this
  before considering any change done; CI runs the same checks.
- `mix test` — ExUnit suite. Tests drive a `Plug.Router` SpecRouter
  (see `test/test_helper.exs`) with `Plug.Test` and stub the Authify
  token/JWKS/userinfo endpoints with Bypass.
- `mix credo --strict` — style/lint (configuration in `.credo.exs`).
- `mix format` — formatting.

## Conventions

- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit
  subjects (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`; use `!` or
  a `BREAKING CHANGE:` footer for breaking changes). Release-please derives
  versions and changelog entries from them, so commit messages are functional.
- Do not hand-edit the version in `mix.exs` (`@version`), the released sections
  of `CHANGELOG.md`, or `.release-please-manifest.json`; release-please owns
  them. See [Publishing](#publishing).
- HTTP: use `Req` for HTTP calls made by this library (never httpoison,
  tesla or httpc). `oauth2` (a fixed dependency) uses Tesla internally for
  the token exchange; we document pointing its adapter at Finch in the
  README rather than adding another HTTP client.
- Zero-warning, formatted, credo-clean code; `mix precommit` must pass.
- No Ecto, no database — CI needs no services.
- Error tuples (`{:error, reason}`) over raising in library code paths;
  the strategy converts failures into ueberauth failure errors.
- The strategy requires the session (`Plug.Session`) to carry the nonce
  and PKCE verifier between the request and callback phases; Phoenix apps
  provide this by default.

## Security-sensitive behavior (be careful changing)

- PKCE S256 and the per-login nonce are core security features; mirror the
  Ruby gem's behavior when touching the callback flow.
- ID token verification: RS256 only, kid-based key selection with a JWKS
  refetch on kid-miss, leeway on time-based claims.
- Never send the client secret or code verifier anywhere except the token
  endpoint.

## Dependency advisories

`mix hex.audit` is currently clean. Runtime dependencies carry security
floors in `mix.exs` (`jose >= 1.11.13`, `mint >= 1.12.1`, `hpax >= 1.1.1`,
`plug >= 1.21.0`, `plug_crypto >= 2.2.1`) so consumers of the published hex
package cannot resolve vulnerable versions; test-only `cowboy`/`cowlib` are
pinned in `mix.lock`. Re-run `mix hex.audit` when updating dependencies and
record any new accepted advisory here.

## Testing notes

- Tests that mutate `Application` environment are `async: false`.
- `Ueberauth.Strategy.Authify.JWKSCache.clear/0` is available to reset the
  JWKS cache between tests. The cache ETS table is owned by the
  `JWKSCache` process supervised by `UeberauthAuthify.Application`; callers
  never own it.
- Upstream Authify API quirks are cataloged in the owner's
  `AUTHIFY_API_NOTES.md`; append new findings there rather than opening
  issues directly.

## Publishing

Releases are automated with [release-please](https://github.com/googleapis/release-please)
in `.github/workflows/release.yml`, driven by Conventional Commits on `main`:

- Pushes to `main` let release-please open/update a release PR that bumps
  `@version` in `mix.exs`, `.release-please-manifest.json`, and `CHANGELOG.md`.
- Merging the release PR creates the `vX.Y.Z` tag and GitHub Release; the same
  workflow then checks out the tag, runs `mix compile --warnings-as-errors` and
  `mix test`, and publishes with `mix hex.publish --yes`.
- Configuration lives in `release-please-config.json` (native `elixir`
  strategy; `include-component-in-tag: false` keeps `vX.Y.Z` tags, and
  `bump-minor-pre-major`/`bump-patch-for-minor-pre-major` keep 0.x breaking
  changes on minor and features on patch).

Required secrets:

- `HEX_API_KEY` — a hex.pm key with API write permission. hex.pm has no
  trusted-publishing/OIDC support like rubygems.org, so a key is required.
- `AUTO_RELEASE_TOKEN` — optional but recommended personal access token
  (contents, issues, and pull-requests write) so release PRs trigger CI. When
  unset, the workflow falls back to `GITHUB_TOKEN`; publishing still runs in
  the same workflow, but release PRs will not trigger CI workflows and the
  repository setting "Allow GitHub Actions to create and approve pull requests"
  must be enabled.