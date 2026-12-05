using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace IdentityServer.Tests;

/// <summary>Regression tests for standards gaps found in the endpoint review (RFC 9457, OIDC Core max_age/auth_time, REST).</summary>
public class StandardsComplianceTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private async Task<string> AdminTokenAsync()
    {
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["identity.manage"]);
        return await _client.GetClientCredentialsTokenAsync(id, secret, "identity.manage");
    }

    // ---------- RFC 9457 problem details ----------

    [Fact]
    public async Task Errors_from_the_management_api_are_rfc9457_problem_details()
    {
        var token = await AdminTokenAsync();

        var notFound = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, "/api/v1/clients/does-not-exist", null, token));
        var body = await notFound.ReadJsonAsync();

        Assert.Equal(HttpStatusCode.NotFound, notFound.StatusCode);
        Assert.Equal("application/problem+json", notFound.Content.Headers.ContentType?.MediaType);
        Assert.Equal(404, body.GetProperty("status").GetInt32());
        Assert.True(body.TryGetProperty("type", out _));
        Assert.True(body.TryGetProperty("title", out _));
        Assert.True(body.TryGetProperty("traceId", out _));
        Assert.True(body.TryGetProperty("correlationId", out _));
        Assert.Equal("not_found", body.GetProperty("code").GetString());
    }

    [Fact]
    public async Task Validation_errors_are_problem_details_too()
    {
        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/scopes", new { }, await AdminTokenAsync()));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.True((await response.ReadJsonAsync()).TryGetProperty("errors", out _));
    }

    [Fact]
    public async Task Successful_responses_are_still_plain_json()
    {
        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, "/api/v1/roles", null, await AdminTokenAsync()));
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
    }

    // ---------- REST: created resources are addressable ----------

    [Fact]
    public async Task Creating_a_role_returns_201_with_a_location_that_can_be_read()
    {
        var token = await AdminTokenAsync();
        var name = "role-" + ApiFactory.Unique();

        var created = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/roles", new { name }, token));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.NotNull(created.Headers.Location);

        var fetched = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, created.Headers.Location!.PathAndQuery, null, token));
        Assert.Equal(HttpStatusCode.OK, fetched.StatusCode);
        Assert.Equal(name, (await fetched.ReadJsonAsync()).GetProperty("name").GetString());

        var missing = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, "/api/v1/roles/no-such-role", null, token));
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }

    // ---------- OIDC Core: auth_time and max_age ----------

    private sealed class ManualClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public void Advance(TimeSpan by) => _now += by;
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private static string Authorize(string clientId, string challenge, string extra) =>
        AuthHelpers.AuthorizeUrl(clientId, AuthHelpers.CallbackUri, "openid profile", challenge) + extra;

    [Fact]
    public async Task The_id_token_carries_auth_time_equal_to_the_moment_the_user_signed_in()
    {
        var start = DateTimeOffset.UtcNow;
        var clock = new ManualClock(start);
        using var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => { s.RemoveAll<TimeProvider>(); s.AddSingleton<TimeProvider>(clock); }));
        var user = await factory.CreateUserAsync();
        var (id, secret) = await factory.RegisterClientAsync(["authorization_code"], ["openid", "profile"], [AuthHelpers.CallbackUri]);

        var browser = await app.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        clock.Advance(TimeSpan.FromMinutes(3));
        var (verifier, challenge) = AuthHelpers.Pkce();
        var authorize = await browser.GetAsync(Authorize(id, challenge, "&max_age=3600&nonce=n1"));
        var code = System.Web.HttpUtility.ParseQueryString(authorize.Headers.Location!.Query)["code"];
        Assert.False(string.IsNullOrEmpty(code), "a recent sign-in satisfies max_age=3600: " + authorize.Headers.Location);

        var tokens = await (await app.CreateClient().RequestTokenAsync(AuthHelpers.CodeForm(id, secret, AuthHelpers.CallbackUri, code!, verifier))).ReadJsonAsync();
        var idToken = TestHelpers.JwtPayload(tokens.GetProperty("id_token").GetString()!);

        Assert.Equal(System.Text.Json.JsonValueKind.Number, idToken.GetProperty("auth_time").ValueKind);
        Assert.Equal(start.ToUnixTimeSeconds(), idToken.GetProperty("auth_time").GetInt64()); // sign-in time, not code-redemption time
    }

    [Fact]
    public async Task Max_age_counts_from_the_real_sign_in_even_after_the_session_was_renewed()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        using var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => { s.RemoveAll<TimeProvider>(); s.AddSingleton<TimeProvider>(clock); }));
        var user = await factory.CreateUserAsync(roles: ["admin"]);
        var (id, _) = await factory.RegisterClientAsync(["authorization_code"], ["openid", "profile"], [AuthHelpers.CallbackUri]);
        var browser = await app.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);

        // Activity renews the session cookie (and its issue time) without a new password entry.
        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/admin")).StatusCode);
        clock.Advance(TimeSpan.FromMinutes(5)); // 15 minutes since the password, 5 since the renewal

        var (_, challenge) = AuthHelpers.Pkce();
        var strict = await browser.GetAsync(Authorize(id, challenge, "&max_age=600"));
        Assert.Contains("/Account/Login", strict.Headers.Location!.OriginalString); // must re-authenticate

        var relaxed = await browser.GetAsync(Authorize(id, challenge, "&max_age=3600"));
        Assert.StartsWith(AuthHelpers.CallbackUri, relaxed.Headers.Location!.OriginalString); // still within an hour
    }

    [Fact]
    public async Task Max_age_zero_always_forces_a_fresh_sign_in()
    {
        var user = await factory.CreateUserAsync();
        var (id, _) = await factory.RegisterClientAsync(["authorization_code"], ["openid"], [AuthHelpers.CallbackUri]);
        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var (_, challenge) = AuthHelpers.Pkce();

        var response = await browser.GetAsync(AuthHelpers.AuthorizeUrl(id, AuthHelpers.CallbackUri, "openid", challenge) + "&max_age=0");

        Assert.Contains("/Account/Login", response.Headers.Location!.OriginalString);
    }
}
