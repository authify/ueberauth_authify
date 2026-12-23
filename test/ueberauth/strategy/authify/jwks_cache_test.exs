defmodule Ueberauth.Strategy.Authify.JWKSCacheTest do
  use ExUnit.Case, async: false

  import UeberauthAuthify.TestSupport

  alias Ueberauth.Strategy.Authify.JWKSCache

  @table :ueberauth_authify_jwks

  setup do
    bypass = Bypass.open()
    JWKSCache.clear()
    jwks_uri = issuer(bypass) <> "/.well-known/jwks"
    {:ok, bypass: bypass, jwks_uri: jwks_uri}
  end

  test "is owned by a supervised process and survives caller exits", %{
    bypass: bypass,
    jwks_uri: jwks_uri
  } do
    jwk = rsa_key()
    parent = self()

    Bypass.expect(bypass, "GET", "/#{organization()}/.well-known/jwks", fn conn ->
      send(parent, :jwks_fetched)
      respond_json(jwks_body(jwk, "test-kid"), conn, 200)
    end)

    owner = :ets.info(@table, :owner)
    assert owner == Process.whereis(JWKSCache)
    refute owner == self()

    {pid, ref} =
      spawn_monitor(fn ->
        assert {:ok, [_]} = JWKSCache.fetch(jwks_uri)
      end)

    assert_receive {:DOWN, ^ref, :process, ^pid, :normal}
    assert_received :jwks_fetched

    assert {:ok, [_]} = JWKSCache.fetch(jwks_uri)
    refute_received :jwks_fetched
    assert :ets.info(@table, :owner) == Process.whereis(JWKSCache)
    assert :ets.info(@table, :owner) == owner
  end

  test "clear/0 empties the cache", %{bypass: bypass, jwks_uri: jwks_uri} do
    jwk = rsa_key()
    parent = self()

    Bypass.expect(bypass, "GET", "/#{organization()}/.well-known/jwks", fn conn ->
      send(parent, :jwks_fetched)
      respond_json(jwks_body(jwk, "test-kid"), conn, 200)
    end)

    assert {:ok, [_]} = JWKSCache.fetch(jwks_uri)
    assert_received :jwks_fetched

    assert :ok = JWKSCache.clear()
    assert {:ok, [_]} = JWKSCache.fetch(jwks_uri)
    assert_received :jwks_fetched
  end

  test "falls back to fetching when the cache table is unavailable", %{
    bypass: bypass,
    jwks_uri: jwks_uri
  } do
    jwk = rsa_key()

    Bypass.stub(bypass, "GET", "/#{organization()}/.well-known/jwks", fn conn ->
      respond_json(jwks_body(jwk, "test-kid"), conn, 200)
    end)

    :ok = Supervisor.terminate_child(UeberauthAuthify.Supervisor, JWKSCache)

    try do
      assert :ets.whereis(@table) == :undefined
      assert {:ok, [_]} = JWKSCache.fetch(jwks_uri)
      assert :ok = JWKSCache.clear()
    after
      if is_nil(Process.whereis(JWKSCache)) do
        {:ok, _pid} = Supervisor.restart_child(UeberauthAuthify.Supervisor, JWKSCache)
      end
    end
  end

  test "recovers when a pre-existing table is owned by another process", %{
    bypass: bypass,
    jwks_uri: jwks_uri
  } do
    jwk = rsa_key()
    parent = self()

    Bypass.stub(bypass, "GET", "/#{organization()}/.well-known/jwks", fn conn ->
      respond_json(jwks_body(jwk, "test-kid"), conn, 200)
    end)

    :ok = Supervisor.terminate_child(UeberauthAuthify.Supervisor, JWKSCache)
    assert :ets.whereis(@table) == :undefined

    external_owner =
      spawn(fn ->
        :ets.new(@table, [:named_table, :public, :set])
        send(parent, :external_table_created)

        receive do
          :stop -> :ok
        end
      end)

    assert_receive :external_table_created
    assert :ets.info(@table, :owner) == external_owner

    try do
      {:ok, cache_pid} = Supervisor.restart_child(UeberauthAuthify.Supervisor, JWKSCache)
      assert :ets.info(@table, :owner) == external_owner

      Process.exit(external_owner, :kill)

      wait_until(fn ->
        :ets.info(@table, :owner) == cache_pid
      end)

      assert {:ok, [_]} = JWKSCache.fetch(jwks_uri)
    after
      if Process.alive?(external_owner), do: Process.exit(external_owner, :kill)

      cache_pid =
        case Process.whereis(JWKSCache) do
          nil ->
            {:ok, pid} = Supervisor.restart_child(UeberauthAuthify.Supervisor, JWKSCache)
            pid

          pid ->
            pid
        end

      wait_until(fn ->
        :ets.whereis(@table) != :undefined and :ets.info(@table, :owner) == cache_pid
      end)
    end
  end

  test "concurrent fetches and clears survive an owner restart without raising", %{
    bypass: bypass,
    jwks_uri: jwks_uri
  } do
    jwk = rsa_key()

    Bypass.stub(bypass, "GET", "/#{organization()}/.well-known/jwks", fn conn ->
      respond_json(jwks_body(jwk, "test-kid"), conn, 200)
    end)

    owner = Process.whereis(JWKSCache)
    assert is_pid(owner)

    tasks =
      for _ <- 1..10 do
        Task.async(fn ->
          for _ <- 1..5 do
            assert {:ok, [_]} = JWKSCache.fetch(jwks_uri)
            assert :ok = JWKSCache.clear()
          end

          :ok
        end)
      end

    Process.exit(owner, :kill)

    wait_until(fn ->
      case Process.whereis(JWKSCache) do
        pid when is_pid(pid) and pid != owner -> true
        _ -> false
      end
    end)

    assert Enum.all?(Task.await_many(tasks, 15_000), &(&1 == :ok))
    assert {:ok, [_]} = JWKSCache.fetch(jwks_uri)
    assert Process.whereis(JWKSCache) == :ets.info(@table, :owner)
  end

  defp wait_until(fun, attempts \\ 200)

  defp wait_until(fun, attempts) do
    cond do
      fun.() ->
        :ok

      attempts <= 0 ->
        flunk("timed out waiting for condition")

      true ->
        Process.sleep(10)
        wait_until(fun, attempts - 1)
    end
  end
end
