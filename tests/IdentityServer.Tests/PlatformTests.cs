using System.Net;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

public class PlatformTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Theory]
    [InlineData("/health/live")]
    [InlineData("/health/ready")]
    public async Task Health_endpoints_are_ok(string path)
    {
        var response = await _client.GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Discovery_document_advertises_endpoints_and_pkce()
    {
        var response = await _client.GetAsync("/.well-known/openid-configuration");
        var doc = await response.ReadJsonAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.EndsWith("/connect/authorize", doc.GetProperty("authorization_endpoint").GetString());
        Assert.EndsWith("/connect/token", doc.GetProperty("token_endpoint").GetString());
        Assert.EndsWith("/connect/userinfo", doc.GetProperty("userinfo_endpoint").GetString());
        Assert.EndsWith("/connect/endsession", doc.GetProperty("end_session_endpoint").GetString());
        Assert.EndsWith("/connect/introspect", doc.GetProperty("introspection_endpoint").GetString());
        Assert.EndsWith("/connect/revocation", doc.GetProperty("revocation_endpoint").GetString());
        Assert.EndsWith("/.well-known/jwks", doc.GetProperty("jwks_uri").GetString());
        Assert.Equal(["S256"], doc.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(e => e.GetString()!).ToArray());

        var grants = doc.GetProperty("grant_types_supported").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Contains("authorization_code", grants);
        Assert.Contains("client_credentials", grants);
        Assert.Contains("refresh_token", grants);
        Assert.DoesNotContain("password", grants);   // OAuth 2.1 / RFC 9700
        Assert.DoesNotContain("implicit", grants);
        Assert.Equal(["code"], doc.GetProperty("response_types_supported").EnumerateArray().Select(e => e.GetString()!).ToArray());
    }

    [Theory]
    [InlineData("/api/connect/token")]
    [InlineData("/api/Account/getuserInfo")]
    [InlineData("/api/Account/userregister")]
    public async Task Old_non_standard_routes_no_longer_exist(string path)
    {
        var response = await _client.PostAsync(path, new FormUrlEncodedContent(new Dictionary<string, string>()));
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Responses_carry_security_headers_and_correlation_id()
    {
        var response = await _client.GetAsync("/health/live");

        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Contains("frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.True(response.Headers.Contains("X-Correlation-ID"));
    }

    [Fact]
    public async Task Csp_lets_swagger_ui_fetch_its_json_but_stays_strict_everywhere_else()
    {
        // Regression: 'default-src none' with no connect-src made the browser block Swagger UI's own request
        // ("Failed to fetch /swagger/v1/swagger.json"). Non-browser clients never noticed.
        var swagger = (await _client.GetAsync("/swagger/index.html")).Headers.GetValues("Content-Security-Policy").Single();
        var strict = (await _client.GetAsync("/health/live")).Headers.GetValues("Content-Security-Policy").Single();

        Assert.Contains("connect-src 'self'", swagger);
        Assert.Contains("default-src 'self'", swagger);
        Assert.Contains("frame-ancestors 'none'", swagger);

        Assert.Contains("default-src 'none'", strict);
        Assert.Contains("connect-src 'self'", strict);
        Assert.DoesNotContain("unsafe-inline", strict);
        Assert.DoesNotContain("unsafe-eval", swagger);
    }

    [Fact]
    public void Only_development_lets_pages_connect_to_other_localhost_ports_for_browser_tooling()
    {
        // Visual Studio Browser Link and hot reload connect to their own localhost port; blocking them only floods the console.
        var development = IdentityServer.Web.Middleware.SecurityHeadersMiddleware.Strict(isDevelopment: true);
        Assert.Contains("ws://localhost:*", development);
        Assert.Contains("http://localhost:*", development);

        var production = IdentityServer.Web.Middleware.SecurityHeadersMiddleware.Strict(isDevelopment: false);
        Assert.Contains("connect-src 'self';", production);
        Assert.DoesNotContain("localhost", production);
        Assert.DoesNotContain("unsafe-inline", development);
    }

    [Fact]
    public async Task Token_responses_are_never_cacheable()
    {
        var response = await _client.RequestTokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = "nope", ["client_secret"] = "nope" });
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task Static_files_outside_assets_are_not_served()
    {
        // wwwroot may contain key material in dev; only /assets is public.
        var response = await _client.GetAsync("/server-signing-certificate.pfx");
        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Unknown_client_gets_standard_oauth_error_with_real_status_code()
    {
        var response = await _client.RequestTokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = "ghost", ["client_secret"] = "x" });
        var body = await response.ReadJsonAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("invalid_client", body.GetProperty("error").GetString());
        Assert.True(response.Headers.WwwAuthenticate.Count > 0 || body.TryGetProperty("error_description", out _));
        Assert.False(body.TryGetProperty("code", out _), "no proprietary envelope fields on OAuth errors");
    }

    [Fact]
    public async Task First_start_seeds_the_three_roles_and_exactly_one_super_administrator()
    {
        var found = await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserQueryService>().GetByMobileAsync(ApiFactory.SuperAdminMobile));
        Assert.True(found.Succeeded);
        Assert.Equal([AppRoles.SuperAdmin], found.Value!.Roles); // the seeded account is the super admin, not a plain admin

        var roles = await factory.WithServiceAsync(sp => sp.GetRequiredService<IRoleService>().ListAsync());
        Assert.Equal(AppRoles.All.Order(), roles.Select(r => r.Name).Order());
        Assert.Equal(1, roles.Single(r => r.Name == AppRoles.SuperAdmin).UserCount);
        Assert.Equal(0, roles.Single(r => r.Name == AppRoles.Admin).UserCount); // admins are created later, by the super admin
    }

    [Fact]
    public async Task Admin_panel_redirects_anonymous_users_to_login()
    {
        var client = factory.CreateClient(new() { AllowAutoRedirect = false });
        var response = await client.GetAsync("/admin/users");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("/Account/Login", response.Headers.Location!.OriginalString);
    }
}
