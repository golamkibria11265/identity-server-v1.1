using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>RFC 7591 dynamic client registration (/connect/register).</summary>
public class DynamicRegistrationTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private const string TestInitialAccessToken = "test-initial-access-token-0123456789"; // test-only value

    private WebApplicationFactory<Program> Enabled(string? initialAccessToken = null) => factory.WithWebHostBuilder(b =>
    {
        b.UseSetting("Registration:Enabled", "true");
        if (initialAccessToken is not null) b.UseSetting("Registration:InitialAccessToken", initialAccessToken);
    });

    private static object ClaudeLikeMetadata(string redirect = "https://claude.example/api/mcp/auth_callback") => new
    {
        client_name = "MCP client",
        redirect_uris = new[] { redirect },
        grant_types = new[] { "authorization_code", "refresh_token" },
        response_types = new[] { "code" },
        token_endpoint_auth_method = "none"
    };

    [Fact]
    public async Task Registration_is_off_by_default_and_not_advertised()
    {
        var client = factory.CreateClient();

        var response = await client.PostAsJsonAsync("/connect/register", ClaudeLikeMetadata());
        var discovery = await (await client.GetAsync("/.well-known/openid-configuration")).ReadJsonAsync();

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.False(discovery.TryGetProperty("registration_endpoint", out _));
    }

    [Fact]
    public async Task Discovery_lists_the_api_scopes_but_not_the_administrators_only_one()
    {
        var discovery = await (await factory.CreateClient().GetAsync("/.well-known/openid-configuration")).ReadJsonAsync();
        var scopes = discovery.GetProperty("scopes_supported").EnumerateArray().Select(e => e.GetString()!).ToList();

        Assert.Contains("mcp:connect", scopes);
        Assert.Contains("openid", scopes);
        Assert.DoesNotContain("identity.manage", scopes);
        Assert.Equal(scopes.Count, scopes.Distinct().Count());
    }

    [Fact]
    public async Task Rfc8414_metadata_matches_the_openid_configuration_and_advertises_registration()
    {
        using var app = Enabled();
        var client = app.CreateClient();

        var oidc = await (await client.GetAsync("/.well-known/openid-configuration")).ReadJsonAsync();
        var response = await client.GetAsync("/.well-known/oauth-authorization-server");
        var rfc8414 = await response.ReadJsonAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(oidc.GetProperty("issuer").GetString(), rfc8414.GetProperty("issuer").GetString());
        Assert.Equal(oidc.GetProperty("token_endpoint").GetString(), rfc8414.GetProperty("token_endpoint").GetString());
        Assert.EndsWith("/connect/register", rfc8414.GetProperty("registration_endpoint").GetString());
        Assert.Equal(["S256"], rfc8414.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(e => e.GetString()!).ToArray());
    }

    [Fact]
    public async Task A_registered_public_client_can_sign_a_user_in_with_pkce()
    {
        using var app = Enabled();
        var client = app.CreateClient();

        var discovery = await (await client.GetAsync("/.well-known/openid-configuration")).ReadJsonAsync();
        Assert.EndsWith("/connect/register", discovery.GetProperty("registration_endpoint").GetString());

        var response = await client.PostAsJsonAsync("/connect/register", ClaudeLikeMetadata(AuthHelpers.CallbackUri));
        var registered = await response.ReadJsonAsync();
        Assert.True(response.StatusCode == HttpStatusCode.Created, registered.ToString());

        var clientId = registered.GetProperty("client_id").GetString()!;
        Assert.StartsWith("dcr-", clientId);
        Assert.Equal("none", registered.GetProperty("token_endpoint_auth_method").GetString());
        Assert.False(registered.TryGetProperty("client_secret", out _));
        Assert.Contains("offline_access", registered.GetProperty("scope").GetString());
        Assert.True(registered.GetProperty("client_id_issued_at").GetInt64() > 0);

        var user = await factory.CreateUserAsync();
        var tokens = await factory.SignInWithCodeAsync(clientId, secret: null, user.Email, ApiFactory.StrongPassword, "openid profile offline_access");
        Assert.True(tokens.TryGetProperty("refresh_token", out _));

        var audit = await factory.WithServiceAsync(sp => sp.GetRequiredService<IAuditReader>()
            .QueryAsync(new AuditQuery(Action: "client.register.dynamic", PageSize: 200)));
        Assert.Contains(audit.Items, e => e.Target == clientId && e.Success);
    }

    [Theory]
    [InlineData("client_secret_basic", "https://app.example/cb", null, "invalid_client_metadata")]   // confidential clients: admin only
    [InlineData("none", "javascript:alert(1)", null, "invalid_redirect_uri")]
    [InlineData("none", "http://evil.example/cb", null, "invalid_redirect_uri")]                       // http only on loopback
    [InlineData("none", "https://app.example/cb#fragment", null, "invalid_redirect_uri")]
    [InlineData("none", "https://app.example/cb", "openid identity.manage", "invalid_client_metadata")] // management scope never
    public async Task Bad_metadata_gets_the_rfc7591_error(string authMethod, string redirect, string? scope, string expectedError)
    {
        using var app = Enabled();

        var response = await app.CreateClient().PostAsJsonAsync("/connect/register", new
        {
            redirect_uris = new[] { redirect },
            token_endpoint_auth_method = authMethod,
            scope
        });
        var body = await response.ReadJsonAsync();

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(expectedError, body.GetProperty("error").GetString());
        Assert.False(string.IsNullOrEmpty(body.GetProperty("error_description").GetString()));
    }

    [Fact]
    public async Task Client_credentials_cannot_be_registered_dynamically()
    {
        using var app = Enabled();

        var response = await app.CreateClient().PostAsJsonAsync("/connect/register", new
        {
            redirect_uris = new[] { "https://app.example/cb" }, grant_types = new[] { "client_credentials" }
        });

        Assert.Equal("invalid_client_metadata", (await response.ReadJsonAsync()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task With_an_initial_access_token_only_its_holders_can_register()
    {
        using var app = Enabled(TestInitialAccessToken);
        var client = app.CreateClient();

        var anonymous = await client.PostAsJsonAsync("/connect/register", ClaudeLikeMetadata());
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

        var wrong = new HttpRequestMessage(HttpMethod.Post, "/connect/register") { Content = JsonContent.Create(ClaudeLikeMetadata()) };
        wrong.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "not-the-token");
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(wrong)).StatusCode);

        var right = new HttpRequestMessage(HttpMethod.Post, "/connect/register") { Content = JsonContent.Create(ClaudeLikeMetadata()) };
        right.Headers.Authorization = new AuthenticationHeaderValue("Bearer", TestInitialAccessToken);
        Assert.Equal(HttpStatusCode.Created, (await client.SendAsync(right)).StatusCode);
    }
}
