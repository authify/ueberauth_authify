defmodule UeberauthAuthify.Application do
  @moduledoc false

  use Application

  @impl Application
  def start(_type, _args) do
    children = [
      Ueberauth.Strategy.Authify.JWKSCache
    ]

    Supervisor.start_link(children, strategy: :one_for_one, name: UeberauthAuthify.Supervisor)
  end
end
