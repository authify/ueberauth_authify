defmodule Ueberauth.Strategy.Authify.JWKSCache do
  @moduledoc """
  A process-independent cache for organization JWKS documents.

  Signing keys are cached per JWKS URI in a public ETS table owned by this
  module's supervised process (started by `UeberauthAuthify.Application`), so
  cache entries survive the exit of the request processes that populate or
  read them. The cache is refreshed whenever an ID token references a `kid`
  that is missing from the cached keys (rotated signing keys) or a signature
  check fails against them.

  Reads and writes tolerate the table being absent (for example during a
  supervised restart) and fall back to fetching directly instead of raising.
  """

  use GenServer

  @table :ueberauth_authify_jwks

  @doc """
  Starts the process that owns the JWKS cache table.
  """
  def start_link(_opts \\ []) do
    GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
  end

  @doc """
  Returns the signing keys for `jwks_uri`, fetching (and caching) them when
  not already cached or when `force: true` is passed.
  """
  @spec fetch(binary(), keyword()) :: {:ok, [map()]} | {:error, binary()}
  def fetch(jwks_uri, opts \\ []) do
    force? = Keyword.get(opts, :force, false)

    case lookup(jwks_uri) do
      {:ok, keys} when not force? ->
        {:ok, keys}

      _ ->
        do_fetch(jwks_uri)
    end
  end

  @doc """
  Empties the cache. Intended for tests.
  """
  @spec clear() :: :ok
  def clear do
    :ets.delete_all_objects(@table)
    :ok
  rescue
    ArgumentError -> :ok
  end

  @impl GenServer
  def init(:ok) do
    {:ok, ensure_table()}
  end

  @impl GenServer
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{owner_monitor: ref}) do
    {:noreply, ensure_table()}
  end

  def handle_info(_message, state) do
    {:noreply, state}
  end

  defp do_fetch(jwks_uri) do
    headers = [{"accept", "application/json"}]

    case Req.get(jwks_uri, headers: headers, retry: false) do
      {:ok, %{status: 200, body: %{"keys" => keys}}} when is_list(keys) ->
        cache_put(jwks_uri, keys)
        {:ok, keys}

      {:ok, %{status: status}} ->
        {:error, "Could not fetch the Authify JWKS from #{jwks_uri}: HTTP #{status}"}

      {:error, exception} ->
        {:error,
         "Could not fetch the Authify JWKS from #{jwks_uri}: #{Exception.message(exception)}"}
    end
  end

  defp lookup(jwks_uri) do
    case :ets.lookup(@table, jwks_uri) do
      [{^jwks_uri, keys}] -> {:ok, keys}
      [] -> :miss
    end
  rescue
    ArgumentError -> :miss
  end

  defp cache_put(jwks_uri, keys) do
    :ets.insert(@table, {jwks_uri, keys})
    :ok
  rescue
    ArgumentError -> :ok
  end

  defp ensure_table do
    case :ets.whereis(@table) do
      :undefined ->
        case create_table() do
          :ok -> %{owner_monitor: nil}
          :exists -> ensure_table()
        end

      tid ->
        case table_owner(tid) do
          owner when is_pid(owner) and owner == self() ->
            %{owner_monitor: nil}

          owner when is_pid(owner) ->
            %{owner_monitor: Process.monitor(owner)}

          _other ->
            ensure_table()
        end
    end
  end

  defp create_table do
    :ets.new(@table, [
      :named_table,
      :public,
      :set,
      read_concurrency: true,
      write_concurrency: true
    ])

    :ok
  rescue
    ArgumentError -> :exists
  end

  defp table_owner(tid) do
    :ets.info(tid, :owner)
  rescue
    ArgumentError -> nil
  end
end
