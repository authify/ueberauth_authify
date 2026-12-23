# Contributing to ueberauth_authify

Thanks for your interest in contributing!

## Getting started

1. Fork the repository and clone your fork.
2. Ensure the pinned toolchain is active (`asdf install` picks up
   `.tool-versions`: Elixir 1.20.4 / Erlang 29.0.5).
3. Install dependencies and verify the suite is green:

   ```shell
   mix deps.get
   mix precommit
   ```

## Making changes

- Match the existing code style; `mix format` handles formatting.
- `mix precommit` must pass before any commit: it compiles with
  `--warnings-as-errors`, checks formatting, runs the tests and
  `mix credo --strict`.
- Write commit subjects as [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`; breaking changes
  use `!` or a `BREAKING CHANGE:` footer). Releases and changelog entries are
  generated from them.
- Add or update tests for any behavior change. The suite uses
  `Plug.Test` with a `SpecRouter` and `Bypass` to stub the Authify
  token/JWKS/userinfo endpoints — see `test/test_helper.exs` and
  `test/support/authify_test_support.exs`.
- This strategy aims for feature parity with the Ruby
  [`omniauth-authify`](https://github.com/authify/omniauth-authify) gem; if
  you are changing OAuth/OIDC flow behavior, check the Ruby gem first and
  mirror it.

## Security

The PKCE (S256) flow, the per-login nonce and RS256 ID token verification
are core security features. Changes to them must be covered by tests, and
the client secret or PKCE verifier must never leave the token exchange.

Report security vulnerabilities privately to the maintainer rather than
opening a public issue.

## Pull requests

1. Create a feature branch.
2. Make your change, with tests.
3. Run `mix precommit` and make sure it passes.
4. Open a pull request describing what changed and why.

## Releasing

Releases are automated with
[release-please](https://github.com/googleapis/release-please) on pushes to
`main`, driven by Conventional Commits. While the project is pre-1.0,
breaking changes bump the minor version and features bump the patch version.

1. Merging conventional commits to `main` opens or updates a release PR that
   bumps `@version` in `mix.exs`, `.release-please-manifest.json`, and
   `CHANGELOG.md`.
2. Merging the release PR makes release-please create the `vX.Y.Z` tag and
   GitHub Release.
3. The same workflow checks out that tag, runs `mix compile --warnings-as-errors`
   and `mix test`, and publishes to hex.pm with `mix hex.publish --yes`.

Do not hand-edit the version in `mix.exs`, the released sections of
`CHANGELOG.md`, or `.release-please-manifest.json`. Maintainers need the
`HEX_API_KEY` repository or organization secret (a hex.pm key with API write
permission). Setting `AUTO_RELEASE_TOKEN` (a personal access token with
contents, issues, and pull-requests write) is recommended so release PRs run
CI; without it the workflow falls back to `GITHUB_TOKEN` and publishing still
runs, but release PRs do not trigger CI and the repository setting "Allow
GitHub Actions to create and approve pull requests" must be enabled.