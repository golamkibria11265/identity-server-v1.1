using System.Net;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Configuration;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.DependencyInjection;
using IdentityServer.Infrastructure.Identity;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace IdentityServer.Tests;

/// <summary>Regression tests for the full security review: each one failed (or could not be written) before its fix.</summary>
public class SecurityAuditTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();
    private static Task<HttpResponseMessage> Get(HttpClient c, string url, string token) => c.SendAsync(TestHelpers.Json(HttpMethod.Get, url, null, token));

    // ---------- a role is not a management credential ----------

    [Fact]
    public async Task A_super_administrators_ordinary_app_token_cannot_use_the_management_api()
    {
        // e.g. the super admin signed in to some merchant portal: that portal now holds a token with role=superadmin.
        var token = await factory.LoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword, scope: "openid profile roles");
        Assert.Equal(HttpStatusCode.Forbidden, (await Get(_client, "/api/v1/users", token)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Get(_client, "/api/v1/clients", token)).StatusCode);

        var managementToken = await factory.LoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        Assert.Equal(HttpStatusCode.OK, (await Get(_client, "/api/v1/users", managementToken)).StatusCode);
    }

    [Fact]
    public async Task An_ordinary_user_never_receives_identity_manage_even_from_an_app_allowed_to_request_it()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var token = await factory.LoginAsync(user.Email, ApiFactory.StrongPassword); // asks for identity.manage

        var scopes = TestHelpers.JwtPayload(token).TryGetProperty("scope", out var s) ? s.ToString() : "";
        Assert.DoesNotContain("identity.manage", scopes);
        Assert.Equal(HttpStatusCode.Forbidden, (await Get(_client, "/api/v1/users", token)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Get(_client, "/api/v1/clients", token)).StatusCode);
    }

    [Fact]
    public async Task An_administrator_with_identity_manage_is_still_only_an_administrator()
    {
        var admin = await factory.SignedInAsync("admin"); // token carries identity.manage
        var response = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/users", new
        {
            name = "Should Fail", email = $"x-{ApiFactory.Unique()}@test.local", mobileNumber = ApiFactory.NewMobile(),
            password = ApiFactory.StrongPassword, roles = new[] { "admin" }
        }, admin.Token));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);              // cannot create admins
        Assert.Equal(HttpStatusCode.Forbidden, (await Get(_client, "/api/v1/clients", admin.Token)).StatusCode); // no platform API
    }

    // ---------- clients vs users ----------

    [Fact]
    public async Task A_service_token_is_never_treated_as_a_user()
    {
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["identity.manage"]);
        var token = await _client.GetClientCredentialsTokenAsync(id, secret, "identity.manage");
        Assert.Equal("client", TestHelpers.JwtPayload(token).GetProperty("subject_kind").GetString());
        Assert.Equal(HttpStatusCode.Forbidden, (await Get(_client, "/api/v1/me", token)).StatusCode);
    }

    [Theory]
    [InlineData("1001")]
    [InlineData("42")]
    public async Task All_digit_client_ids_are_rejected_because_they_look_like_user_ids(string clientId)
    {
        var result = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId, DisplayName = "Numeric", ClientType = ClientKind.Confidential,
            GrantTypes = ["client_credentials"], Scopes = ["openid"]
        }));
        Assert.False(result.Succeeded);
    }

    [Theory]
    [InlineData(ClientKind.Public, new[] { "authorization_code" }, new[] { "openid", "identity.manage" })]
    [InlineData(ClientKind.Confidential, new[] { "password" }, new[] { "openid" })]  // not an OAuth 2.1 grant
    [InlineData(ClientKind.Public, new[] { "implicit" }, new[] { "openid" })]
    public async Task Non_standard_grants_and_identity_manage_on_public_clients_are_rejected(string type, string[] grants, string[] scopes)
    {
        var result = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = "client-" + ApiFactory.Unique(), DisplayName = "Rejected", ClientType = type,
            GrantTypes = grants.ToList(), Scopes = scopes.ToList(), RedirectUris = ["https://app.example.com/cb"]
        }));
        Assert.False(result.Succeeded);
    }

    [Fact]
    public async Task Access_tokens_carry_personal_data_only_for_the_scopes_granted()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var token = await factory.LoginAsync(user.Email, ApiFactory.StrongPassword, scope: "openid");
        var claims = TestHelpers.JwtPayload(token);
        Assert.False(claims.TryGetProperty("email", out _));
        Assert.False(claims.TryGetProperty("phone_number", out _));
        Assert.False(claims.TryGetProperty("preferred_username", out _));

        var withEmail = TestHelpers.JwtPayload(await factory.LoginAsync(user.Email, ApiFactory.StrongPassword, scope: "openid email"));
        Assert.Equal(user.Email, withEmail.GetProperty("email").GetString());
    }

    // ---------- revocation ----------

    [Fact]
    public async Task Demoting_an_administrator_kills_their_access_tokens_immediately()
    {
        var admin = await factory.SignedInAsync("admin");
        Assert.Equal(HttpStatusCode.OK, (await Get(_client, "/api/v1/users", admin.Token)).StatusCode);

        var demoted = await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserRoleService>().SetRolesAsync(admin.Id, ["user"]));
        Assert.True(demoted.Succeeded, demoted.Error?.Message);

        Assert.Equal(HttpStatusCode.Unauthorized, (await Get(_client, "/api/v1/users", admin.Token)).StatusCode);
    }

    [Fact]
    public async Task Removing_a_scope_from_an_application_revokes_its_existing_refresh_tokens()
    {
        var user = await factory.CreateUserAsync();
        var (id, secret) = await factory.RegisterClientAsync(["authorization_code", "refresh_token"], ["openid", "profile", "offline_access"], [AuthHelpers.CallbackUri]);
        var login = await factory.SignInWithCodeAsync(id, secret, user.Email, ApiFactory.StrongPassword, "openid profile offline_access");
        var refresh = login.GetProperty("refresh_token").GetString()!;

        var narrowed = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().UpdateAsync(id, new UpdateClientRequest
        {
            DisplayName = "Narrowed", GrantTypes = ["authorization_code", "refresh_token"], Scopes = ["openid", "offline_access"],
            RedirectUris = [AuthHelpers.CallbackUri]
        }));
        Assert.True(narrowed.Succeeded, narrowed.Error?.Message);

        var refreshed = await _client.RequestTokenAsync(new()
        {
            ["grant_type"] = "refresh_token", ["client_id"] = id, ["client_secret"] = secret, ["refresh_token"] = refresh
        });
        Assert.NotEqual(HttpStatusCode.OK, refreshed.StatusCode);
    }

    // ---------- passwords and lockout ----------

    [Fact]
    public async Task Guessing_the_current_password_through_change_password_locks_the_account()
    {
        var user = await factory.SignedInAsync("user");
        for (var i = 0; i < 5; i++) // test MaxFailedAccessAttempts = 5
        {
            var wrong = await _client.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/me/password",
                new { currentPassword = $"Wrong-Guess#{i}x1", newPassword = "Brand-New-Passw0rd!x" }, user.Token));
            Assert.NotEqual(HttpStatusCode.NoContent, wrong.StatusCode);
        }

        var locked = await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserQueryService>().GetByIdAsync(user.Id));
        Assert.True(locked.Value!.IsLockedOut);
    }

    [Fact]
    public async Task Completing_a_password_reset_lifts_a_lockout()
    {
        var user = await factory.CreateUserAsync();
        var token = await factory.WithServiceAsync(async sp =>
        {
            var users = sp.GetRequiredService<Microsoft.AspNetCore.Identity.UserManager<IdentityServer.Infrastructure.Persistence.Entities.AspNetUser>>();
            var entity = await users.FindByIdAsync(user.Id.ToString());
            await users.SetLockoutEndDateAsync(entity!, DateTimeOffset.UtcNow.AddHours(1));
            return await users.GeneratePasswordResetTokenAsync(entity!);
        });

        var reset = await factory.WithServiceAsync(sp => sp.GetRequiredService<IPasswordService>().CompleteResetAsync(
            new CompletePasswordResetRequest { Identifier = user.Email, Token = token, NewPassword = "Fresh-Passw0rd!x9" }));
        Assert.True(reset.Succeeded, reset.Error?.Message);

        var after = await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserQueryService>().GetByIdAsync(user.Id));
        Assert.False(after.Value!.IsLockedOut);
    }

    [Fact]
    public void Password_reset_messages_are_limited_per_account_whatever_the_ip()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var throttle = new PasswordResetThrottle(new MemoryCache(new MemoryCacheOptions()), clock);

        Assert.True(throttle.TryAcquire("victim@example.com"));
        Assert.False(throttle.TryAcquire("VICTIM@example.com ")); // same person, within the cooldown
        Assert.True(throttle.TryAcquire("someone-else@example.com"));

        var sent = 1;
        for (var i = 0; i < 10; i++)
        {
            clock.Advance(TimeSpan.FromMinutes(2));
            if (throttle.TryAcquire("victim@example.com")) sent++;
        }
        Assert.Equal(5, sent); // at most five an hour
    }

    private sealed class ManualClock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;
        public void Advance(TimeSpan by) => _now += by;
        public override DateTimeOffset GetUtcNow() => _now;
    }

    // ---------- smaller correctness bugs ----------

    [Fact]
    public async Task An_administrator_can_read_their_own_profile()
    {
        var admin = await factory.SignedInAsync("admin");
        Assert.Equal(HttpStatusCode.OK, (await Get(_client, "/api/v1/me", admin.Token)).StatusCode);
    }

    [Fact]
    public async Task An_absurd_page_number_is_handled_not_a_server_error()
    {
        var token = await factory.LoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        Assert.Equal(HttpStatusCode.OK, (await Get(_client, $"/api/v1/users?page={int.MaxValue}&pageSize=100", token)).StatusCode);
    }

    // ---------- production configuration ----------

    [Theory]
    [InlineData("TokenServer:AllowInsecureTransport", "true")]
    [InlineData("TokenServer:Issuer", "")]
    [InlineData("TokenServer:Issuer", "http://identity.example.com/")]
    [InlineData("Security:RequireHttps", "false")]
    [InlineData("Security:EnableSwagger", "true")]
    [InlineData("Security:LockoutMinutes", "15")]
    [InlineData("Security:MaxFailedAccessAttempts", "20")]
    [InlineData("Security:PasswordMinLength", "8")]
    [InlineData("AllowedHosts", "*")]
    [InlineData("AllowedHosts", "[IDENTITY_HOSTNAME]")]
    [InlineData("Security:SessionIdleMinutes", "30")]
    [InlineData("Security:RequireAdminMfa", "false")]
    [InlineData("ConnectionStrings:DefaultConnection", "Server=db;User Id=app;Password=[DB_APP_PASSWORD]")]
    [InlineData("BootstrapSuperAdmin:Password", "[STRONG_ADMIN_PASSWORD]")]
    public void Production_refuses_to_start_with_an_insecure_setting(string key, string value)
    {
        var settings = new Dictionary<string, string?>
        {
            ["AllowedHosts"] = "identity.example.com",
            ["TokenServer:Issuer"] = "https://identity.example.com/",
            [key] = value
        };
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        var validation = new ProductionSafetyValidation(new Env("Production"), configuration);

        var token = validation.Validate(null, configuration.GetSection("TokenServer").Get<TokenServerOptions>() ?? new());
        var security = validation.Validate(null, configuration.GetSection("Security").Get<SecurityOptions>() ?? new());
        Assert.True(token.Failed || security.Failed, $"{key}={value} should stop a production start");

        // ...and the same settings are fine for local development.
        var dev = new ProductionSafetyValidation(new Env("Development"), configuration);
        Assert.False(dev.Validate(null, configuration.GetSection("Security").Get<SecurityOptions>() ?? new()).Failed);
    }

    [Theory]
    [InlineData("https://[IDENTITY_HOSTNAME]/")]
    [InlineData("[PUBLIC_ISSUER]")]
    public void An_issuer_left_as_a_template_placeholder_gets_a_readable_message_not_a_uri_exception(string issuer)
    {
        var error = Assert.Throws<InvalidOperationException>(() => IdentityServer.Web.Extensions.OpenIddictExtensions.ParseIssuer(issuer));
        Assert.Contains("placeholder", error.Message);
        Assert.Contains("TokenServer:Issuer", error.Message);
    }

    [Theory]
    [InlineData("identity.example.com")]
    [InlineData("not a url")]
    public void An_issuer_that_is_not_a_url_is_reported_clearly(string issuer)
    {
        var error = Assert.Throws<InvalidOperationException>(() => IdentityServer.Web.Extensions.OpenIddictExtensions.ParseIssuer(issuer));
        Assert.Contains("absolute URL", error.Message);
    }

    [Theory]
    [InlineData("https://identity.example.com/")]
    [InlineData("http://[::1]:5000/")] // an IPv6 literal is not a placeholder
    public void A_real_issuer_is_accepted(string issuer) =>
        Assert.True(IdentityServer.Web.Extensions.OpenIddictExtensions.ParseIssuer(issuer).IsAbsoluteUri);

    [Fact]
    public void Secure_production_settings_pass()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["AllowedHosts"] = "identity.example.com", ["TokenServer:Issuer"] = "https://identity.example.com/"
        }).Build();
        var validation = new ProductionSafetyValidation(new Env("Production"), configuration);
        Assert.False(validation.Validate(null, new TokenServerOptions { Issuer = "https://identity.example.com/" }).Failed);
        Assert.False(validation.Validate(null, new SecurityOptions()).Failed);
    }

    private sealed class Env(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "IdentityServer";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
