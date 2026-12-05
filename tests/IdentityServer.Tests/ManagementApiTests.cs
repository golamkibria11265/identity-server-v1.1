using System.Net;
using System.Net.Http.Json;
using IdentityServer.Application.Abstractions;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

public class ManagementApiTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private async Task<string> AdminTokenAsync()
    {
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["identity.manage"]);
        return await _client.GetClientCredentialsTokenAsync(id, secret, "identity.manage");
    }

    [Theory]
    [InlineData("/api/v1/users")]
    [InlineData("/api/v1/clients")]
    [InlineData("/api/v1/scopes")]
    [InlineData("/api/v1/roles")]
    [InlineData("/api/v1/audit-logs")]
    public async Task Management_endpoints_reject_anonymous_callers(string path)
    {
        var response = await _client.GetAsync(path);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Service_client_with_manage_scope_gets_audience_and_reaches_the_api()
    {
        var token = await AdminTokenAsync();

        var payload = TestHelpers.JwtPayload(token);
        Assert.Contains("identity-api", payload.GetProperty("aud").ToString());

        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, "/api/v1/users", null, token));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Service_client_without_manage_scope_is_forbidden()
    {
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["read"]);
        var token = await _client.GetClientCredentialsTokenAsync(id, secret, "read");

        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, "/api/v1/users", null, token));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Client_cannot_request_a_scope_it_was_not_granted()
    {
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["read"]);
        var response = await _client.RequestTokenAsync(new()
        {
            ["grant_type"] = "client_credentials", ["client_id"] = id, ["client_secret"] = secret, ["scope"] = "identity.manage"
        });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Created_user_response_never_contains_credentials()
    {
        var token = await AdminTokenAsync();
        var mobile = ApiFactory.NewMobile();

        var create = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/users", new
        {
            name = "Alice Example", email = $"alice-{ApiFactory.Unique()}@test.local", mobileNumber = mobile, password = ApiFactory.StrongPassword, roles = new[] { "user" }
        }, token));
        var raw = await create.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.Created, create.StatusCode);
        Assert.DoesNotContain("password", raw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("securityStamp", raw, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(create.Headers.Location);

        var byMobile = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/users/lookup", new { mobileNumber = mobile }, token));
        Assert.Equal(HttpStatusCode.OK, byMobile.StatusCode);
        Assert.DoesNotContain("hash", await byMobile.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task The_mobile_number_lookup_never_puts_the_number_in_the_url()
    {
        var token = await AdminTokenAsync();
        var user = await factory.CreateUserAsync();

        var oldRoute = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, $"/api/v1/users/by-mobile/{Uri.EscapeDataString(user.Mobile)}", null, token));
        Assert.Equal(HttpStatusCode.NotFound, oldRoute.StatusCode);

        var found = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/users/lookup", new { mobileNumber = user.Mobile }, token));
        Assert.Equal(HttpStatusCode.OK, found.StatusCode);
        Assert.Equal(user.Id, (await found.ReadJsonAsync()).GetProperty("id").GetInt64());

        var missing = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/users/lookup", new { mobileNumber = ApiFactory.NewMobile() }, token));
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);

        var anonymous = await _client.PostAsJsonAsyncSafe("/api/v1/users/lookup", new { mobileNumber = user.Mobile });
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
    }

    [Fact]
    public async Task Weak_password_is_rejected_with_problem_details()
    {
        var token = await AdminTokenAsync();
        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/users", new
        {
            name = "Bob Weak", email = $"bob-{ApiFactory.Unique()}@test.local", mobileNumber = ApiFactory.NewMobile(), password = "short1!"
        }, token));
        var body = await response.ReadJsonAsync();

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(400, body.GetProperty("status").GetInt32());
        Assert.True(body.TryGetProperty("errors", out _));
    }

    [Fact]
    public async Task Duplicate_email_and_mobile_conflict()
    {
        var user = await factory.CreateUserAsync();
        var token = await AdminTokenAsync();

        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/users", new
        {
            name = "Dup", email = user.Email, mobileNumber = ApiFactory.NewMobile(), password = ApiFactory.StrongPassword
        }, token));

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Fact]
    public async Task Unknown_role_cannot_be_assigned()
    {
        var token = await AdminTokenAsync();
        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/users", new
        {
            name = "Eve Role", email = $"eve-{ApiFactory.Unique()}@test.local", mobileNumber = ApiFactory.NewMobile(), password = ApiFactory.StrongPassword, roles = new[] { "superuser" }
        }, token));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Client_registration_via_api_returns_secret_once_and_validates_input()
    {
        var token = await AdminTokenAsync();
        var clientId = "api-client-" + ApiFactory.Unique();

        var create = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/clients", new
        {
            clientId, displayName = "Billing Service", clientType = "confidential", grantTypes = new[] { "client_credentials" }, scopes = new[] { "read" }
        }, token));
        var created = await create.ReadJsonAsync();
        Assert.Equal(HttpStatusCode.Created, create.StatusCode);
        Assert.False(string.IsNullOrEmpty(created.GetProperty("clientSecret").GetString()));

        var get = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, $"/api/v1/clients/{clientId}", null, token));
        Assert.DoesNotContain("clientSecret", await get.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);

        var bad = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/clients", new
        {
            clientId = "bad-" + ApiFactory.Unique(), displayName = "Bad", clientType = "confidential",
            grantTypes = new[] { "authorization_code" }, scopes = new[] { "openid" }, redirectUris = new[] { "http://evil.example.com/cb" }
        }, token));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
    }

    [Fact]
    public async Task Rotating_the_secret_invalidates_the_old_one()
    {
        var (id, oldSecret) = await factory.RegisterClientAsync(["client_credentials"], ["read"]);
        var rotated = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RotateSecretAsync(id));
        var newSecret = rotated.Value!.ClientSecret!;

        var oldAttempt = await _client.RequestTokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = id, ["client_secret"] = oldSecret, ["scope"] = "read" });
        var newAttempt = await _client.RequestTokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = id, ["client_secret"] = newSecret, ["scope"] = "read" });

        Assert.Equal(HttpStatusCode.Unauthorized, oldAttempt.StatusCode);
        Assert.Equal(HttpStatusCode.OK, newAttempt.StatusCode);
    }

    [Fact]
    public async Task Updating_a_client_keeps_its_secret_working()
    {
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["read"]);
        var update = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().UpdateAsync(id,
            new IdentityServer.Application.Contracts.UpdateClientRequest { DisplayName = "Renamed", GrantTypes = ["client_credentials"], Scopes = ["read", "write"] }));
        Assert.True(update.Succeeded, update.Error?.Message);

        var token = await _client.RequestTokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = id, ["client_secret"] = secret, ["scope"] = "write" });
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
    }

    [Fact]
    public async Task Disabled_client_cannot_obtain_tokens_and_can_be_re_enabled()
    {
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["read"]);
        await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().SetEnabledAsync(id, false));

        var blocked = await _client.RequestTokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = id, ["client_secret"] = secret, ["scope"] = "read" });
        Assert.NotEqual(HttpStatusCode.OK, blocked.StatusCode);

        await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().SetEnabledAsync(id, true));
        var allowed = await _client.RequestTokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = id, ["client_secret"] = secret, ["scope"] = "read" });
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
    }

    [Fact]
    public async Task Audit_log_records_administrative_actions()
    {
        var token = await AdminTokenAsync();
        await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/scopes", new { name = "audit." + ApiFactory.Unique(), resources = new[] { "audit-api" } }, token));

        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, "/api/v1/audit-logs?action=scope.create", null, token));
        var body = await response.ReadJsonAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(body.GetProperty("total").GetInt32() >= 1);
    }

    [Fact]
    public async Task Protected_scope_cannot_be_deleted()
    {
        var token = await AdminTokenAsync();
        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Delete, "/api/v1/scopes/identity.manage", null, token));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }
}
