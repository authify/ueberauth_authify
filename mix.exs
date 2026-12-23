defmodule UeberauthAuthify.MixProject do
  use Mix.Project

  @version "0.1.1"
  @source_url "https://github.com/authify/ueberauth_authify"

  def project do
    [
      app: :ueberauth_authify,
      version: @version,
      name: "Ueberauth Authify",
      description:
        "An Ueberauth strategy for Authify, a self-hosted multi-tenant OIDC identity provider.",
      elixir: "~> 1.16",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      docs: docs(),
      package: package(),
      aliases: aliases()
    ]
  end

  def cli do
    [
      preferred_envs: [
        credo: :test,
        precommit: :test
      ]
    ]
  end

  # Run `mix precommit` after making changes to catch issues early.
  defp aliases do
    [
      precommit: [
        "compile --warnings-as-errors",
        "deps.unlock --unused",
        "format --check-formatted",
        "test",
        "credo --strict"
      ]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  def application do
    [
      extra_applications: [:logger],
      mod: {UeberauthAuthify.Application, []}
    ]
  end

  defp deps do
    [
      {:ueberauth, "~> 0.10"},
      {:oauth2, "~> 2.1"},
      {:joken, "~> 2.6"},
      # Security floor for jose: clears EEF-CVE-2026-65625 through
      # EEF-CVE-2026-65632 (including HIGH EEF-CVE-2026-65629), fixed in
      # 1.11.13.
      {:jose, ">= 1.11.13 and < 2.0.0"},
      {:req, "~> 0.7"},
      # Security floors for runtime transitive dependencies. The published
      # package ships no mix.lock, so without these constraints a consumer can
      # resolve a vulnerable version. All current mint advisories are fixed in
      # 1.12.0 (including the CRITICAL EEF-CVE-2026-144982 and HIGH
      # EEF-CVE-2026-140329); the floor uses the latest patch release.
      {:mint, ">= 1.12.1"},
      # hpax (req -> finch -> mint -> hpax): clears EEF-CVE-2026-129527,
      # EEF-CVE-2026-139970 and EEF-CVE-2026-144493, fixed in 1.1.1.
      {:hpax, ">= 1.1.1"},
      # plug (ueberauth -> plug): clears EEF-CVE-2026-130409 and
      # EEF-CVE-2026-135639 (HIGH), EEF-CVE-2026-120287 and
      # EEF-CVE-2026-155471; fixed in 1.20.4, 1.20.5 and 1.21.0.
      {:plug, ">= 1.21.0"},
      # plug_crypto (plug -> plug_crypto): clears EEF-CVE-2026-105963,
      # fixed in 2.2.1.
      {:plug_crypto, ">= 2.2.1"},
      # Dev/test
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.34", only: :dev, runtime: false},
      {:bypass, "~> 2.1", only: :test}
    ]
  end

  defp docs do
    [
      extras: [
        "CHANGELOG.md": [title: "Changelog"],
        "CONTRIBUTING.md": [title: "Contributing"],
        LICENSE: [title: "License"],
        "README.md": [title: "Overview"]
      ],
      main: "readme",
      source_url: @source_url,
      source_ref: "v#{@version}",
      formatters: ["html"]
    ]
  end

  defp package do
    [
      description:
        "An Ueberauth strategy for Authify, a self-hosted multi-tenant OIDC identity provider.",
      files: ["lib", "mix.exs", "README.md", "LICENSE", "CHANGELOG.md", "CONTRIBUTING.md"],
      licenses: ["MIT"],
      links: %{
        Changelog: "#{@source_url}/blob/main/CHANGELOG.md",
        GitHub: @source_url
      }
    ]
  end
end
