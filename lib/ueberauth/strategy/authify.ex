defmodule Ueberauth.Strategy.Authify do
  @moduledoc """
  Provides an Ueberauth strategy for authenticating with
  [Authify](https://github.com/authify/authify), a self-hosted, multi-tenant
  identity provider implementing OpenID Connect on top of OAuth 2.0.

  Since Authify is multi-tenant, both the server base URL and the organization
  slug are required; all endpoints (authorize, token, userinfo and JWKS) are
  scoped to the organization. Configure the site and OAuth credentials under
  the `Ueberauth.Strategy.Authify.OAuth` namespace:

      config :ueberauth, Ueberauth.Strategy.Authify.OAuth,
        site: "https://authify.example.com",
        client_id: "YOUR_CLIENT_ID",
        client_secret: "YOUR_CLIENT_SECRET"

  and register the provider with its organization:

      config :ueberauth, Ueberauth,
        providers: [
          authify: {Ueberauth.Strategy.Authify, [organization: "my-org"]}
        ]

  ## Options

    * `:organization` (required) - the Authify organization slug
    * `:default_scope` - scopes requested from Authify; defaults to
      `"openid profile email"`. `"openid"` is required for an ID token
    * `:uid_field` - the ID token claim used as the uid; defaults to `:sub`
    * `:verify_id_token` - verify the ID token signature and claims
      (recommended, default). When enabled, the ID token claims remain
      authoritative and additional profile claims are merged from the
      userinfo endpoint on a best-effort basis. Set to `false` to rely
      solely on the userinfo endpoint
    * `:leeway` - seconds of slack allowed when validating time-based ID
      token claims; defaults to `60`
    * `:pkce` - use PKCE (S256) for the authorization code exchange; enabled
      by default

  The request phase also forwards an optional `prompt` request parameter
  (Authify honors `prompt=consent`) and an optional `max_age` parameter.

  ### `max_age` limitation

  The strategy forwards `max_age` and, when it is set, requires the ID token
  to contain an `auth_time` claim within `max_age` (missing or stale
  `auth_time` fails validation). However, Authify (through v0.30.x) does not
  support `max_age` on the authorization endpoint and sets `auth_time` to the
  access token's issuance time rather than the end user's last
  authentication time. As a result, requesting `max_age` does not force
  Authify to re-authenticate the user or detect a long-lived Authify session;
  the client-side validation is retained for compatibility with Authify
  releases that honor `max_age` and with compliant OIDC providers.

  ## Flow

  1. The request phase redirects to the organization's authorize endpoint
     with a per-login `nonce` and a PKCE `code_challenge`, both stored in the
     session for the callback.
  2. The callback phase exchanges the authorization code (with the PKCE
     verifier) for tokens, verifies the RS256 ID token against the
     organization's JWKS (refetching on key rotation) and validates the
     `iss`, `sub`, `aud`, `exp`, `iat`, `nonce` and (when `max_age` was
     requested) `auth_time` claims.
  3. After ID token verification the strategy fetches the organization's
     userinfo endpoint with the access token and merges its claims into the
     user used for `info` and `extra.raw_info.user`. Authify's ID token only
     includes a subset of profile claims, so this fills in fields such as
     `given_name`, `family_name`, `picture`, `zoneinfo`, `website` and
     `phone_number`. The fetch is best-effort: if it fails, returns no usable
     claims, returns a missing/blank `sub`, or returns a different `sub`, the
     verified ID token claims are used alone. `extra.raw_info.id_info` always
     contains only the verified ID token claims.
  4. The raw merged user claims, verified ID token claims and the full
     `%OAuth2.AccessToken{}` are available in `extra.raw_info`. A `429` from
     the token endpoint produces the stable `rate_limited` failure key and
     includes any `Retry-After` header in the failure message.

  The strategy requires the session (via `Plug.Session`) to carry the nonce
  and PKCE verifier between the two phases; Phoenix applications already
  provide this.

  Misconfiguration (a missing `:site` or `:organization`) fails the request
  phase with a `missing_configuration` error rather than redirecting the
  user to Authify with a broken URL.
  """

  use Ueberauth.Strategy,
    uid_field: :sub,
    default_scope: "openid profile email",
    organization: nil,
    verify_id_token: true,
    leeway: 60,
    pkce: true,
    oauth2_module: Ueberauth.Strategy.Authify.OAuth

  alias OAuth2.{AccessToken, Error, Response}
  alias Ueberauth.Auth.{Credentials, Extra, Info}
  alias Ueberauth.Strategy.Authify.JWTValidator

  @authorize_params_session_key "ueberauth_authify.authorize_params"

  @doc """
  Handles the redirect to the organization's Authify authorize endpoint.
  """
  @impl Ueberauth.Strategy
  def handle_request!(conn) do
    otp_app = option(conn, :otp_app)
    organization = option(conn, :organization)

    if missing_configuration?(otp_app, organization) do
      set_errors!(conn, [
        error("missing_configuration", "The :site and :organization options are required")
      ])
    else
      nonce = new_nonce()
      verifier = if option(conn, :pkce), do: new_code_verifier()
      max_age = forwarded_param(conn, "max_age")

      stored = %{nonce: nonce}
      stored = if verifier, do: Map.put(stored, :code_verifier, verifier), else: stored
      stored = if max_age, do: Map.put(stored, :max_age, max_age), else: stored

      params =
        [
          scope: option(conn, :default_scope),
          redirect_uri: callback_url(conn),
          nonce: nonce
        ]
        |> with_state_param(conn)
        |> maybe_put(:prompt, forwarded_param(conn, "prompt"))
        |> maybe_put(:max_age, max_age)
        |> put_pkce(verifier)

      conn
      |> fetch_session()
      |> put_session(@authorize_params_session_key, stored)
      |> redirect!(oauth_module(conn).authorize_url!(params, oauth_opts(conn, organization)))
    end
  end

  @doc """
  Handles the callback from Authify, exchanging the code for tokens and
  verifying the ID token while building the auth struct components.
  """
  @impl Ueberauth.Strategy
  def handle_callback!(%{params: %{"error" => error}} = conn)
      when is_binary(error) and error != "" do
    set_errors!(conn, [
      error(error, conn.params["error_description"] || conn.params["error_reason"] || "")
    ])
  end

  def handle_callback!(%{params: %{"code" => code}} = conn)
      when is_binary(code) and code != "" do
    {conn, stored} = pop_stored_authorize_params(conn)
    organization = option(conn, :organization)

    params =
      [code: code, redirect_uri: callback_url(conn)]
      |> maybe_put(:code_verifier, stored[:code_verifier])

    case oauth_module(conn).get_token(params, oauth_opts(conn, organization)) do
      {:ok, client} ->
        handle_token(conn, client.token, stored)

      {:error, %Response{} = response} ->
        set_errors!(conn, [provider_error(response)])

      {:error, %Error{reason: reason}} ->
        set_errors!(conn, [error("invalid_credentials", reason)])
    end
  end

  def handle_callback!(conn) do
    set_errors!(conn, [error("missing_code", "No code received")])
  end

  @doc """
  Cleans up the private area of the connection used during the callback.
  """
  @impl Ueberauth.Strategy
  def handle_cleanup!(conn) do
    conn
    |> put_private(:ueberauth_authify_token, nil)
    |> put_private(:ueberauth_authify_user, nil)
    |> put_private(:ueberauth_authify_id_info, nil)
  end

  @doc """
  The uid for the user, from the `:uid_field` claim (default `sub`).
  """
  @impl Ueberauth.Strategy
  def uid(conn) do
    user(conn)[to_string(option(conn, :uid_field))]
  end

  @doc """
  Includes the credentials from the Authify token response.
  """
  @impl Ueberauth.Strategy
  def credentials(%{private: %{ueberauth_authify_token: %AccessToken{} = token}}) do
    %Credentials{
      token: token.access_token,
      refresh_token: token.refresh_token,
      token_type: token.token_type,
      expires: not is_nil(token.expires_at),
      expires_at: token.expires_at,
      scopes: scopes(token),
      other: token.other_params
    }
  end

  def credentials(_conn), do: %Credentials{}

  @doc """
  Populates the extra section of the `Ueberauth.Auth` struct with the
  verified ID token claims and the full token.
  """
  @impl Ueberauth.Strategy
  def extra(%{private: private}) do
    %Extra{
      raw_info: %{
        token: Map.get(private, :ueberauth_authify_token),
        user: Map.get(private, :ueberauth_authify_user),
        id_info: Map.get(private, :ueberauth_authify_id_info)
      }
    }
  end

  @doc """
  Fetches the fields to populate the info section of the `Ueberauth.Auth`
  struct, from the standard OIDC claims.

  Note that `location` is mapped from `zoneinfo` (an IANA timezone) and that
  `locale` deliberately does not end up there, mirroring the behavior of the
  Ruby `omniauth-authify` gem.
  """
  @impl Ueberauth.Strategy
  def info(conn) do
    user = user(conn)

    %Info{
      name: user["name"],
      first_name: user["given_name"],
      last_name: user["family_name"],
      nickname: user["preferred_username"],
      email: user["email"],
      image: user["picture"],
      location: user["zoneinfo"],
      phone: user["phone_number"],
      urls: info_urls(user)
    }
  end

  defp info_urls(%{"website" => website}) when is_binary(website) and website != "",
    do: %{website: website}

  defp info_urls(_user), do: %{}

  defp handle_token(conn, token, stored) do
    conn = put_private(conn, :ueberauth_authify_token, token)
    id_token = token.other_params["id_token"]

    if option(conn, :verify_id_token) do
      verify_id_token(conn, token, id_token, stored)
    else
      fetch_userinfo(conn, token)
    end
  end

  defp verify_id_token(conn, _token, id_token, _stored)
       when not is_binary(id_token) or id_token == "" do
    set_errors!(conn, [error("invalid_credentials", "ID token is required but missing")])
  end

  defp verify_id_token(conn, token, id_token, stored) do
    otp_app = option(conn, :otp_app)
    organization = option(conn, :organization)
    module = oauth_module(conn)

    case JWTValidator.verify(id_token,
           client_id: module.client_id(otp_app),
           issuer: module.base_url(otp_app, organization),
           jwks_uri: module.base_url(otp_app, organization) <> "/.well-known/jwks",
           nonce: stored[:nonce],
           leeway: option(conn, :leeway),
           max_age: stored[:max_age]
         ) do
      {:ok, claims} ->
        conn
        |> put_private(:ueberauth_authify_id_info, claims)
        |> put_private(:ueberauth_authify_user, claims)
        |> merge_userinfo(token, claims)

      {:error, reason} ->
        set_errors!(conn, [error("invalid_credentials", reason)])
    end
  end

  defp merge_userinfo(conn, token, claims) do
    case request_userinfo(conn, token) do
      {:ok, userinfo} when is_map(userinfo) ->
        if matching_subject?(claims, userinfo) do
          # Keep the verified ID token claims authoritative and fill in any
          # profile claims that only the userinfo endpoint provides.
          put_private(conn, :ueberauth_authify_user, Map.merge(userinfo, claims))
        else
          conn
        end

      _ ->
        conn
    end
  end

  defp matching_subject?(claims, %{"sub" => sub}) when is_binary(sub) and sub != "",
    do: sub == claims["sub"]

  defp matching_subject?(_claims, _userinfo), do: false

  defp fetch_userinfo(conn, token) do
    case request_userinfo(conn, token) do
      {:ok, %{} = user} ->
        if valid_userinfo_subject?(user) do
          put_private(conn, :ueberauth_authify_user, user)
        else
          set_errors!(conn, [
            error("invalid_credentials", "Fetching userinfo failed: missing subject claim")
          ])
        end

      {:ok, _body} ->
        set_errors!(conn, [
          error("invalid_credentials", "Fetching userinfo failed: expected a JSON object")
        ])

      {:error, %Response{status_code: 429} = response} ->
        set_errors!(conn, [rate_limited_error(response)])

      {:error, %Response{} = response} ->
        set_errors!(conn, [provider_error(response, "Fetching userinfo failed")])

      {:error, %Error{reason: reason}} ->
        set_errors!(conn, [error("invalid_credentials", reason)])
    end
  end

  defp valid_userinfo_subject?(%{"sub" => sub}) when is_binary(sub) and sub != "", do: true
  defp valid_userinfo_subject?(_user), do: false

  defp request_userinfo(conn, token) do
    otp_app = option(conn, :otp_app)
    organization = option(conn, :organization)

    case oauth_module(conn).get_userinfo(token, otp_app: otp_app, organization: organization) do
      {:ok, %Response{status_code: status, body: body}} when status in 200..399 ->
        {:ok, body}

      {:ok, %Response{} = response} ->
        {:error, response}

      {:error, %Response{} = response} ->
        {:error, response}

      {:error, %Error{} = error} ->
        {:error, error}
    end
  rescue
    exception in Jason.DecodeError ->
      # A malformed JSON userinfo response must not crash the callback; treat
      # it like any other userinfo failure.
      {:error, %Error{reason: Exception.message(exception)}}
  end

  defp user(%{private: %{ueberauth_authify_user: user}}) when is_map(user), do: user
  defp user(_conn), do: %{}

  defp pop_stored_authorize_params(conn) do
    conn = fetch_session(conn)
    stored = get_session(conn, @authorize_params_session_key)

    conn =
      conn
      |> delete_session(@authorize_params_session_key)
      |> put_private(:ueberauth_authify_stored, true)

    {conn, normalize_stored(stored)}
  end

  defp normalize_stored(%{} = params) do
    %{
      nonce: param_value(params, :nonce),
      code_verifier: param_value(params, :code_verifier),
      max_age: param_value(params, :max_age)
    }
  end

  defp normalize_stored(_stored), do: %{nonce: nil, code_verifier: nil, max_age: nil}

  defp param_value(params, key) when is_map(params) do
    Map.get(params, key) || Map.get(params, to_string(key))
  end

  defp missing_configuration?(otp_app, organization) do
    module = option_module()
    blank?(module.site(otp_app)) or blank?(organization)
  end

  defp oauth_module(conn), do: option(conn, :oauth2_module)

  defp option_module do
    Keyword.get(default_options(), :oauth2_module, Ueberauth.Strategy.Authify.OAuth)
  end

  defp oauth_opts(conn, organization) do
    conn
    |> oauth_opts()
    |> Keyword.put(:organization, organization)
  end

  defp oauth_opts(conn) do
    if otp_app = option(conn, :otp_app), do: [otp_app: otp_app], else: []
  end

  defp option(conn, key) do
    default = Keyword.get(default_options(), key)
    conn |> options() |> Keyword.get(key, default)
  end

  defp forwarded_param(conn, name) do
    case conn.params do
      %{^name => value} when is_binary(value) and value != "" -> value
      _ -> nil
    end
  end

  defp put_pkce(params, nil), do: params

  defp put_pkce(params, verifier) do
    challenge = :crypto.hash(:sha256, verifier) |> Base.url_encode64(padding: false)

    params
    |> Keyword.put(:code_challenge, challenge)
    |> Keyword.put(:code_challenge_method, "S256")
  end

  defp new_nonce do
    :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)
  end

  defp new_code_verifier do
    :crypto.strong_rand_bytes(64) |> Base.url_encode64(padding: false)
  end

  defp scopes(%AccessToken{} = token) do
    token.other_params["scope"]
    |> case do
      scope when is_binary(scope) -> String.split(scope, " ", trim: true)
      _ -> []
    end
  end

  defp provider_error(response, default_message \\ "The token exchange failed")

  defp provider_error(%Response{status_code: 429} = response, _default_message) do
    rate_limited_error(response)
  end

  defp provider_error(%Response{body: body}, default_message) when is_map(body) do
    error(
      Map.get(body, "error") || "invalid_credentials",
      Map.get(body, "error_description") || default_message
    )
  end

  defp provider_error(%Response{}, default_message) do
    error("invalid_credentials", default_message)
  end

  defp rate_limited_error(%Response{headers: headers}) do
    case retry_after(headers) do
      nil ->
        error("rate_limited", "Authify rate limit exceeded. Please try again later.")

      retry_after ->
        error(
          "rate_limited",
          "Authify rate limit exceeded. Please try again later " <>
            "(Retry-After: #{retry_after})."
        )
    end
  end

  defp retry_after(headers) when is_list(headers) do
    Enum.find_value(headers, fn
      {key, value} -> if header_name(key) == "retry-after", do: value
      _other -> nil
    end)
    |> normalize_header_value()
  end

  defp retry_after(headers) when is_map(headers) do
    Enum.find_value(headers, fn {key, value} ->
      if header_name(key) == "retry-after", do: value
    end)
    |> normalize_header_value()
  end

  defp retry_after(_headers), do: nil

  defp header_name(key) when is_binary(key), do: String.downcase(key)
  defp header_name(key) when is_atom(key), do: key |> Atom.to_string() |> String.downcase()
  defp header_name(_key), do: nil

  defp normalize_header_value(value) when is_binary(value) and value != "", do: value
  defp normalize_header_value(value) when is_integer(value), do: to_string(value)
  defp normalize_header_value(_value), do: nil

  defp maybe_put(params, _key, nil), do: params
  defp maybe_put(params, key, value), do: Keyword.put(params, key, value)

  defp blank?(value), do: value in [nil, ""]
end
