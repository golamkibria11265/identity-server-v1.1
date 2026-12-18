using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Clients;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Tests;

/// <summary>Per-client security options: private_key_jwt client authentication, pushed authorization requests, token lifetime.</summary>
public class ClientSecurityProfileTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    // ---------- key set rules ----------

    private static (RsaSecurityKey Key, string PublicJwk) NewRsa(string kid = "k1", int bits = 2048)
    {
        var rsa = RSA.Create(bits);
        var key = new RsaSecurityKey(rsa) { KeyId = kid };
        var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = kid });
        return (key, JsonSerializer.Serialize(new { keys = new[] { jwk } }));
    }

    [Fact]
    public void A_public_rsa_key_set_is_accepted()
    {
        Assert.Null(ClientRules.JsonWebKeySetProblem(NewRsa().PublicJwk));
    }

    [Fact]
    public void A_key_set_with_private_key_material_is_rejected()
    {
        var rsa = RSA.Create(2048);
        var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(rsa) { KeyId = "leak" });
        var json = JsonSerializer.Serialize(new { keys = new[] { jwk } });

        Assert.Contains("private key material", ClientRules.JsonWebKeySetProblem(json));
    }

    [Fact]
    public void Weak_symmetric_and_id_less_keys_are_rejected()
    {
        Assert.Contains("at least 2048", ClientRules.JsonWebKeySetProblem(NewRsa(bits: 1024).PublicJwk));
        Assert.Contains("symmetric", ClientRules.JsonWebKeySetProblem("""{"keys":[{"kty":"oct","kid":"s","k":"c2VjcmV0c2VjcmV0c2VjcmV0"}]}"""));
        Assert.Contains("kid", ClientRules.JsonWebKeySetProblem(NewRsa(kid: "").PublicJwk.Replace("\"kid\":\"\",", "")));
        Assert.Contains("not a valid JWK Set", ClientRules.JsonWebKeySetProblem("not json"));
        Assert.Contains("between 1 and", ClientRules.JsonWebKeySetProblem("""{"keys":[]}"""));
    }

    [Fact]
    public void An_elliptic_curve_public_key_is_accepted_and_an_unknown_curve_is_not()
    {
        var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(new ECDsaSecurityKey(ECDsa.Create(ec.ExportParameters(false))) { KeyId = "e1" });
        Assert.Null(ClientRules.JsonWebKeySetProblem(JsonSerializer.Serialize(new { keys = new[] { jwk } })));
        Assert.Contains("P-256", ClientRules.JsonWebKeySetProblem("""{"keys":[{"kty":"EC","kid":"e","crv":"secp256k1","x":"AA","y":"AA"}]}"""));
    }

    [Fact]
    public void Profile_rules_reject_contradictory_combinations()
    {
        string[] code = ["authorization_code"];
        var ok = NewRsa().PublicJwk;

        Assert.Empty(ClientRules.SecurityProfileProblems("confidential", "private_key_jwt", ok, false, null, false, code));
        Assert.Contains(ClientRules.SecurityProfileProblems("confidential", "private_key_jwt", null, false, null, false, code), p => p.Contains("requires JsonWebKeySet"));
        Assert.Contains(ClientRules.SecurityProfileProblems("confidential", "private_key_jwt", ok, true, null, false, code), p => p.Contains("no shared secret"));
        Assert.Contains(ClientRules.SecurityProfileProblems("public", "private_key_jwt", null, false, null, false, code), p => p.Contains("public client cannot authenticate"));
        Assert.Contains(ClientRules.SecurityProfileProblems("confidential", null, null, false, 59, false, code), p => p.Contains("between 60 and 86400"));
        Assert.Contains(ClientRules.SecurityProfileProblems("confidential", null, null, false, null, true, ["client_credentials"]), p => p.Contains("authorization_code"));
    }

    // ---------- private_key_jwt end to end ----------

    private async Task<string> IssuerAsync() =>
        (await (await _client.GetAsync("/.well-known/openid-configuration")).ReadJsonAsync()).GetProperty("issuer").GetString()!;

    private async Task<string> AssertionAsync(string clientId, RsaSecurityKey key)
    {
        var now = DateTime.UtcNow;
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            Audience = await IssuerAsync(),
            Claims = new Dictionary<string, object> { ["sub"] = clientId, ["jti"] = Guid.NewGuid().ToString("N") },
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(2),
            TokenType = "client-authentication+jwt", // the "typ" header OpenIddict requires on client assertions
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256)
        });
    }

    private Task<HttpResponseMessage> TokenWithAssertionAsync(string clientId, string assertion) =>
        _client.RequestTokenAsync(new()
        {
            ["grant_type"] = "client_credentials", ["client_id"] = clientId, ["scope"] = "read",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = assertion
        });

    private async Task<(string ClientId, RsaSecurityKey Key)> RegisterKeyClientAsync(int? lifetime = null)
    {
        var clientId = "pkj-" + ApiFactory.Unique();
        var (key, jwks) = NewRsa("k-" + ApiFactory.Unique());
        var result = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId, DisplayName = "Key client", ClientType = "confidential", GrantTypes = ["client_credentials"], Scopes = ["read"],
            AuthenticationMethod = "private_key_jwt", JsonWebKeySet = jwks, AccessTokenLifetimeSeconds = lifetime
        }));
        Assert.True(result.Succeeded, result.Error?.Message + " " + string.Join(';', result.Error?.Details ?? []));
        Assert.Null(result.Value!.ClientSecret); // there is no shared secret to leak
        return (clientId, key);
    }

    [Fact]
    public async Task A_private_key_jwt_client_gets_a_token_with_a_signed_assertion_and_has_no_secret()
    {
        var (clientId, key) = await RegisterKeyClientAsync();

        var response = await TokenWithAssertionAsync(clientId, await AssertionAsync(clientId, key));
        var body = await response.ReadJsonAsync();

        Assert.True(response.IsSuccessStatusCode, body.ToString());
        Assert.Equal("read", TestHelpers.JwtPayload(body.GetProperty("access_token").GetString()!).GetProperty("scope").GetString());
    }

    [Fact]
    public async Task An_assertion_signed_with_another_key_is_refused()
    {
        var (clientId, _) = await RegisterKeyClientAsync();
        var (stranger, _) = NewRsa("k-" + ApiFactory.Unique());

        var response = await TokenWithAssertionAsync(clientId, await AssertionAsync(clientId, stranger));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("invalid_client", (await response.ReadJsonAsync()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_key_client_cannot_have_a_secret_rotated_into_existence()
    {
        var (clientId, _) = await RegisterKeyClientAsync();

        var rotated = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RotateSecretAsync(clientId));

        Assert.False(rotated.Succeeded);
        Assert.Contains("key pair", rotated.Error!.Message);
    }

    [Fact]
    public async Task Replacing_the_key_set_ends_the_old_keys_and_keeps_every_other_setting()
    {
        var (clientId, oldKey) = await RegisterKeyClientAsync(lifetime: 300);
        var (newKey, newJwks) = NewRsa("k-" + ApiFactory.Unique());

        var updated = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().UpdateAsync(clientId, new UpdateClientRequest
        {
            DisplayName = "Key client", GrantTypes = ["client_credentials"], Scopes = ["read"], JsonWebKeySet = newJwks
        }));
        Assert.True(updated.Succeeded, updated.Error?.Message);

        Assert.Equal("private_key_jwt", updated.Value!.AuthenticationMethod);
        Assert.Equal(300, updated.Value.AccessTokenLifetimeSeconds); // omitted = kept
        Assert.Equal(HttpStatusCode.Unauthorized, (await TokenWithAssertionAsync(clientId, await AssertionAsync(clientId, oldKey))).StatusCode);
        Assert.True((await TokenWithAssertionAsync(clientId, await AssertionAsync(clientId, newKey))).IsSuccessStatusCode);
    }

    // ---------- access token lifetime ----------

    [Fact]
    public async Task A_client_with_a_shorter_lifetime_gets_shorter_access_tokens()
    {
        var (clientId, key) = await RegisterKeyClientAsync(lifetime: 120);
        var body = await (await TokenWithAssertionAsync(clientId, await AssertionAsync(clientId, key))).ReadJsonAsync();

        var payload = TestHelpers.JwtPayload(body.GetProperty("access_token").GetString()!);
        var span = payload.GetProperty("exp").GetInt64() - payload.GetProperty("iat").GetInt64();

        Assert.InRange(span, 119, 121);
        Assert.InRange(body.GetProperty("expires_in").GetInt32(), 118, 121);
    }

    // ---------- pushed authorization requests ----------

    private async Task<(string ClientId, string Secret)> RegisterCodeClientAsync(bool requirePar)
    {
        var clientId = "par-" + ApiFactory.Unique();
        var result = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId, DisplayName = "PAR client", ClientType = "confidential", GrantTypes = ["authorization_code"],
            Scopes = ["openid"], RedirectUris = [AuthHelpers.CallbackUri], RequirePushedAuthorization = requirePar
        }));
        Assert.True(result.Succeeded, result.Error?.Message);
        return (clientId, result.Value!.ClientSecret!);
    }

    private async Task<HttpResponseMessage> PushAsync(string clientId, string secret, string challenge) =>
        await _client.PostAsync("/connect/par", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = clientId, ["client_secret"] = secret, ["response_type"] = "code", ["redirect_uri"] = AuthHelpers.CallbackUri,
            ["scope"] = "openid", ["code_challenge"] = challenge, ["code_challenge_method"] = "S256", ["state"] = "s1"
        }));

    [Fact]
    public async Task A_pushed_authorization_request_completes_the_code_flow()
    {
        var (clientId, secret) = await RegisterCodeClientAsync(requirePar: true);
        var user = await factory.CreateUserAsync();
        var (verifier, challenge) = AuthHelpers.Pkce();

        var pushed = await PushAsync(clientId, secret, challenge);
        var pushedBody = await pushed.ReadJsonAsync();
        Assert.Equal(HttpStatusCode.Created, pushed.StatusCode);
        var requestUri = pushedBody.GetProperty("request_uri").GetString()!;
        Assert.StartsWith("urn:ietf:params:oauth:request_uri:", requestUri);

        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var authorize = await browser.GetAsync($"/connect/authorize?client_id={clientId}&request_uri={Uri.EscapeDataString(requestUri)}");
        var code = System.Web.HttpUtility.ParseQueryString(authorize.Headers.Location!.Query)["code"];
        Assert.False(string.IsNullOrEmpty(code), "authorize returned: " + authorize.Headers.Location);

        var tokens = await _client.RequestTokenAsync(AuthHelpers.CodeForm(clientId, secret, AuthHelpers.CallbackUri, code!, verifier));
        Assert.True(tokens.IsSuccessStatusCode, (await tokens.ReadJsonAsync()).ToString());
    }

    [Fact]
    public async Task A_client_that_requires_pushed_requests_is_refused_a_plain_authorize_request()
    {
        var (clientId, _) = await RegisterCodeClientAsync(requirePar: true);
        var user = await factory.CreateUserAsync();
        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var (_, challenge) = AuthHelpers.Pkce();

        var response = await browser.GetAsync(AuthHelpers.AuthorizeUrl(clientId, AuthHelpers.CallbackUri, "openid", challenge));

        Assert.DoesNotContain("code=", response.Headers.Location?.OriginalString ?? string.Empty);
        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task A_client_without_the_requirement_can_still_use_either_path()
    {
        var (clientId, secret) = await RegisterCodeClientAsync(requirePar: false);
        var user = await factory.CreateUserAsync();
        var (_, challenge) = AuthHelpers.Pkce();

        Assert.Equal(HttpStatusCode.Created, (await PushAsync(clientId, secret, challenge)).StatusCode);

        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var plain = await browser.GetAsync(AuthHelpers.AuthorizeUrl(clientId, AuthHelpers.CallbackUri, "openid", challenge));
        Assert.Contains("code=", plain.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task The_requirement_can_be_switched_on_and_off_and_discovery_advertises_the_endpoint()
    {
        var (clientId, _) = await RegisterCodeClientAsync(requirePar: false);
        var commands = (Func<bool?, Task<Application.Common.Result<ClientDto>>>)(flag => factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().UpdateAsync(clientId, new UpdateClientRequest
        {
            DisplayName = "PAR client", GrantTypes = ["authorization_code"], Scopes = ["openid"], RedirectUris = [AuthHelpers.CallbackUri], RequirePushedAuthorization = flag
        })));

        Assert.True((await commands(true)).Value!.RequirePushedAuthorization);
        Assert.True((await commands(null)).Value!.RequirePushedAuthorization); // omitted = kept
        Assert.False((await commands(false)).Value!.RequirePushedAuthorization);

        var discovery = await (await _client.GetAsync("/.well-known/openid-configuration")).ReadJsonAsync();
        Assert.EndsWith("/connect/par", discovery.GetProperty("pushed_authorization_request_endpoint").GetString());
    }
}

public class PushedRequestSignInTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Fact]
    public async Task A_pushed_request_survives_the_trip_through_the_login_page()
    {
        var clientId = "par-" + ApiFactory.Unique();
        var created = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId, DisplayName = "PAR client", ClientType = "confidential", GrantTypes = ["authorization_code"],
            Scopes = ["openid"], RedirectUris = [AuthHelpers.CallbackUri], RequirePushedAuthorization = true
        }));
        var secret = created.Value!.ClientSecret!;
        var user = await factory.CreateUserAsync();
        var (verifier, challenge) = AuthHelpers.Pkce();

        var pushed = await factory.CreateClient().PostAsync("/connect/par", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = clientId, ["client_secret"] = secret, ["response_type"] = "code", ["redirect_uri"] = AuthHelpers.CallbackUri,
            ["scope"] = "openid", ["code_challenge"] = challenge, ["code_challenge_method"] = "S256"
        }));
        var requestUri = (await pushed.ReadJsonAsync()).GetProperty("request_uri").GetString()!;

        // The user is NOT signed in yet: authorize bounces to the login page, and after login returns with the same request_uri.
        var browser = factory.CreateClient(new() { AllowAutoRedirect = false, HandleCookies = true });
        var authorizeUrl = $"/connect/authorize?client_id={clientId}&request_uri={Uri.EscapeDataString(requestUri)}";
        var bounce = await browser.GetAsync(authorizeUrl);
        Assert.Contains("/Account/Login", bounce.Headers.Location!.OriginalString);

        var (_, login) = await factory.TryBrowserLoginAsync(user.Email, ApiFactory.StrongPassword, browser);
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);

        var resumed = await browser.GetAsync(authorizeUrl);
        var code = System.Web.HttpUtility.ParseQueryString(resumed.Headers.Location!.Query)["code"];
        Assert.False(string.IsNullOrEmpty(code), "the pushed request must still be usable after sign-in: " + resumed.Headers.Location);
        Assert.True((await factory.CreateClient().RequestTokenAsync(AuthHelpers.CodeForm(clientId, secret, AuthHelpers.CallbackUri, code!, verifier))).IsSuccessStatusCode);
    }
}
