using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdentityServer.Application.Abstractions;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

public partial class OAuthFlowTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private static readonly string[] UserScopes = ["openid", "profile", "email", "roles", "offline_access"];
    private readonly HttpClient _client = factory.CreateClient();

    // ---------- authorization code + PKCE: tokens and session lifecycle ----------

    private Task<(string ClientId, string Secret)> CodeClientAsync(params string[] extraGrants) =>
        factory.RegisterClientAsync(["authorization_code", .. extraGrants], UserScopes, [AuthHelpers.CallbackUri]);

    private Task<JsonElement> SignInAsync((string ClientId, string Secret) client, string identifier, string scope) =>
        factory.SignInWithCodeAsync(client.ClientId, client.Secret, identifier, ApiFactory.StrongPassword, scope);

    [Fact]
    public async Task Code_flow_returns_a_standard_token_response()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var client = await CodeClientAsync("refresh_token");

        var body = await SignInAsync(client, user.Email, "openid profile email offline_access");

        Assert.Equal("Bearer", body.GetProperty("token_type").GetString());
        Assert.True(body.TryGetProperty("access_token", out _));
        Assert.True(body.TryGetProperty("id_token", out _));
        Assert.True(body.TryGetProperty("refresh_token", out _));
        Assert.True(body.TryGetProperty("expires_in", out _));
        foreach (var nonStandard in new[] { "code", "messages", "data", "details", "role" })
        {
            Assert.False(body.TryGetProperty(nonStandard, out _), $"token response must only carry RFC 6749 / OIDC fields, found '{nonStandard}'");
        }

        var claims = TestHelpers.JwtPayload(body.GetProperty("access_token").GetString()!);
        Assert.Equal(user.Id.ToString(), claims.GetProperty("sub").GetString());
        Assert.False(claims.TryGetProperty("security_stamp", out _), "security stamp must never be exposed in a JWT");
        Assert.False(claims.TryGetProperty("asp_net_token", out _), "no proprietary claims in access tokens");
        Assert.True(claims.TryGetProperty("jti", out _), "access tokens carry the standard jti (RFC 7519 / RFC 9068)");
    }

    [Fact]
    public async Task Users_can_sign_in_with_mobile_number_as_well_as_email()
    {
        var user = await factory.CreateUserAsync();
        var (_, response) = await factory.TryBrowserLoginAsync(user.Mobile, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
    }

    [Fact]
    public async Task Wrong_password_is_rejected_and_repeated_failures_lock_the_account()
    {
        var user = await factory.CreateUserAsync();

        for (var i = 0; i < 5; i++)
        {
            var (_, bad) = await factory.TryBrowserLoginAsync(user.Email, "Wrong-Passw0rd!1");
            Assert.Equal(HttpStatusCode.OK, bad.StatusCode); // form shown again, no session
        }

        // Even the CORRECT password is refused while locked - this is what stops credential stuffing.
        var (_, locked) = await factory.TryBrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.OK, locked.StatusCode);
        Assert.Contains("locked", await locked.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);

        await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserCommandService>().UnlockAsync(user.Id));
        var (_, unlocked) = await factory.TryBrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.Redirect, unlocked.StatusCode);
    }

    [Fact]
    public async Task Inactive_users_cannot_sign_in()
    {
        var user = await factory.CreateUserAsync();
        await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserCommandService>().SetActiveAsync(user.Id, false));

        var (_, response) = await factory.TryBrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Deactivating_a_user_kills_their_refresh_tokens()
    {
        var user = await factory.CreateUserAsync();
        var client = await CodeClientAsync("refresh_token");
        var refresh = (await SignInAsync(client, user.Email, "openid offline_access")).GetProperty("refresh_token").GetString()!;
        var (id, secret) = client;

        var ok = await _client.RequestTokenAsync(new() { ["grant_type"] = "refresh_token", ["client_id"] = id, ["client_secret"] = secret, ["refresh_token"] = refresh });
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        var rotated = (await ok.ReadJsonAsync()).GetProperty("refresh_token").GetString()!;

        await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserCommandService>().SetActiveAsync(user.Id, false));

        var denied = await _client.RequestTokenAsync(new() { ["grant_type"] = "refresh_token", ["client_id"] = id, ["client_secret"] = secret, ["refresh_token"] = rotated });
        Assert.NotEqual(HttpStatusCode.OK, denied.StatusCode);
    }

    [Fact]
    public async Task Password_change_invalidates_existing_refresh_tokens()
    {
        var user = await factory.CreateUserAsync();
        var client = await CodeClientAsync("refresh_token");
        var refresh = (await SignInAsync(client, user.Email, "openid offline_access")).GetProperty("refresh_token").GetString()!;

        var change = await factory.WithServiceAsync(sp => sp.GetRequiredService<IPasswordService>().ChangeAsync(user.Id,
            new IdentityServer.Application.Contracts.ChangePasswordRequest { CurrentPassword = ApiFactory.StrongPassword, NewPassword = "Another-Passw0rd!7z" }));
        Assert.True(change.Succeeded, change.Error?.Message);

        var denied = await _client.RequestTokenAsync(new() { ["grant_type"] = "refresh_token", ["client_id"] = client.ClientId, ["client_secret"] = client.Secret, ["refresh_token"] = refresh });
        Assert.NotEqual(HttpStatusCode.OK, denied.StatusCode);
    }

    [Theory]
    [InlineData("password")]   // removed by OAuth 2.1 / RFC 9700
    [InlineData("implicit")]
    [InlineData("urn:ietf:params:oauth:grant-type:jwt-bearer")]
    public async Task Unsupported_grant_types_are_rejected_with_the_standard_error(string grantType)
    {
        var user = await factory.CreateUserAsync();
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["read"]);

        var response = await _client.RequestTokenAsync(new()
        {
            ["grant_type"] = grantType, ["client_id"] = id, ["client_secret"] = secret,
            ["username"] = user.Email, ["password"] = ApiFactory.StrongPassword, ["scope"] = "read"
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("unsupported_grant_type", (await response.ReadJsonAsync()).GetProperty("error").GetString());
    }

    // ---------- self-service ----------

    [Fact]
    public async Task Me_endpoint_returns_only_the_callers_own_profile()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var token = (await SignInAsync(await CodeClientAsync(), user.Email, "openid profile")).GetProperty("access_token").GetString()!;

        var me = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, "/api/v1/me", null, token));
        var body = await me.ReadJsonAsync();

        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        Assert.Equal(user.Id, body.GetProperty("id").GetInt64());

        // A normal user token must not open the management API.
        var users = await _client.SendAsync(TestHelpers.Json(HttpMethod.Get, "/api/v1/users", null, token));
        Assert.Equal(HttpStatusCode.Forbidden, users.StatusCode);
    }

    [Fact]
    public async Task Forgot_password_never_reveals_whether_an_account_exists()
    {
        var known = await _client.PostAsJsonAsyncSafe("/api/v1/password/forgot", new { identifier = (await factory.CreateUserAsync()).Email });
        var unknown = await _client.PostAsJsonAsyncSafe("/api/v1/password/forgot", new { identifier = "nobody@test.local" });

        Assert.Equal(HttpStatusCode.Accepted, known.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, unknown.StatusCode);
    }

    // ---------- authorization code + PKCE (single sign-on) ----------

    [Fact]
    public async Task Authorization_code_flow_with_pkce_signs_the_user_in_end_to_end()
    {
        const string redirect = "https://app.test/callback";
        var user = await factory.CreateUserAsync();
        var (clientId, _) = await factory.RegisterClientAsync(["authorization_code", "refresh_token"], UserScopes, [redirect], type: "public");

        var browser = factory.CreateClient(new() { AllowAutoRedirect = false, HandleCookies = true });
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(48));
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var authorizeUrl = "/connect/authorize?" + string.Join("&",
            $"client_id={clientId}", $"redirect_uri={Uri.EscapeDataString(redirect)}", "response_type=code",
            "scope=" + Uri.EscapeDataString("openid profile email offline_access"),
            $"code_challenge={challenge}", "code_challenge_method=S256", "state=xyz", "nonce=n-0S6");

        // 1. not signed in -> bounced to the login page, original request preserved
        var first = await browser.GetAsync(authorizeUrl);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        var loginUrl = first.Headers.Location!.OriginalString;
        Assert.Contains("/Account/Login", loginUrl);

        // 2. login (antiforgery-protected form)
        var page = await browser.GetAsync(loginUrl);
        var html = await page.Content.ReadAsStringAsync();
        var token = AntiforgeryToken().Match(html).Groups[1].Value;
        Assert.False(string.IsNullOrEmpty(token), "login form must carry an antiforgery token");

        var post = await browser.PostAsync(loginUrl, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token, ["Input.Identifier"] = user.Email, ["Input.Password"] = ApiFactory.StrongPassword
        }));
        Assert.Equal(HttpStatusCode.Redirect, post.StatusCode);

        // 3. back to authorize -> redirected to the client with a code
        var back = await browser.GetAsync(post.Headers.Location!.OriginalString);
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        var callback = back.Headers.Location!;
        Assert.StartsWith(redirect, callback.OriginalString);
        var query = System.Web.HttpUtility.ParseQueryString(callback.Query);
        Assert.Equal("xyz", query["state"]);
        var code = query["code"]!;

        // 4. redeem with the PKCE verifier
        var good = await _client.RequestTokenAsync(CodeForm(clientId, redirect, code, verifier));
        var tokens = await good.ReadJsonAsync();
        Assert.True(good.StatusCode == HttpStatusCode.OK, tokens.ToString());
        Assert.True(tokens.TryGetProperty("id_token", out _));
        Assert.True(tokens.TryGetProperty("refresh_token", out _));

        var userInfo = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo").WithBearer(tokens.GetProperty("access_token").GetString()!);
        var infoResponse = await _client.SendAsync(userInfo);
        var info = await infoResponse.ReadJsonAsync();
        Assert.Equal(HttpStatusCode.OK, infoResponse.StatusCode);
        Assert.Equal(user.Id.ToString(), info.GetProperty("sub").GetString());
        Assert.Equal(user.Email, info.GetProperty("email").GetString());

        // 5. authorization codes are single-use: replaying it must fail
        var replay = await _client.RequestTokenAsync(CodeForm(clientId, redirect, code, verifier));
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
    }

    [Fact]
    public async Task Authorization_code_with_wrong_pkce_verifier_is_rejected()
    {
        const string redirect = "https://app.test/callback";
        var user = await factory.CreateUserAsync();
        var (clientId, _) = await factory.RegisterClientAsync(["authorization_code"], UserScopes, [redirect], type: "public");
        var browser = factory.CreateClient(new() { AllowAutoRedirect = false, HandleCookies = true });
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes("the-real-verifier-0123456789-0123456789-abcdef")));
        var authorizeUrl = $"/connect/authorize?client_id={clientId}&redirect_uri={Uri.EscapeDataString(redirect)}&response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256";

        var first = await browser.GetAsync(authorizeUrl);
        var loginUrl = first.Headers.Location!.OriginalString;
        var token = AntiforgeryToken().Match(await (await browser.GetAsync(loginUrl)).Content.ReadAsStringAsync()).Groups[1].Value;
        var post = await browser.PostAsync(loginUrl, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token, ["Input.Identifier"] = user.Email, ["Input.Password"] = ApiFactory.StrongPassword
        }));
        var back = await browser.GetAsync(post.Headers.Location!.OriginalString);
        var code = System.Web.HttpUtility.ParseQueryString(back.Headers.Location!.Query)["code"]!;

        var wrong = await _client.RequestTokenAsync(CodeForm(clientId, redirect, code, "an-attacker-guessed-verifier-0123456789-0123456789"));
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
    }

    [Fact]
    public async Task Authorization_code_flow_without_pkce_is_rejected()
    {
        const string redirect = "https://app.test/callback";
        var (clientId, _) = await factory.RegisterClientAsync(["authorization_code"], UserScopes, [redirect], type: "public");
        var browser = factory.CreateClient(new() { AllowAutoRedirect = false });

        var response = await browser.GetAsync($"/connect/authorize?client_id={clientId}&redirect_uri={Uri.EscapeDataString(redirect)}&response_type=code&scope=openid");

        // OpenIddict reports the error to the client's redirect URI (or renders it) - it must never proceed to login.
        Assert.DoesNotContain("/Account/Login", response.Headers.Location?.OriginalString ?? string.Empty);
    }

    [Fact]
    public async Task Authorization_with_unregistered_redirect_uri_is_rejected()
    {
        var (clientId, _) = await factory.RegisterClientAsync(["authorization_code"], UserScopes, ["https://app.test/callback"], type: "public");
        var browser = factory.CreateClient(new() { AllowAutoRedirect = false });

        var response = await browser.GetAsync($"/connect/authorize?client_id={clientId}&redirect_uri={Uri.EscapeDataString("https://evil.test/steal")}&response_type=code&scope=openid&code_challenge=abc&code_challenge_method=S256");

        Assert.DoesNotContain("evil.test", response.Headers.Location?.OriginalString ?? string.Empty);
        Assert.DoesNotContain("/Account/Login", response.Headers.Location?.OriginalString ?? string.Empty);
    }

    // ---------- helpers ----------

    private static Dictionary<string, string> CodeForm(string clientId, string redirect, string code, string verifier) => new()
    {
        ["grant_type"] = "authorization_code", ["client_id"] = clientId, ["redirect_uri"] = redirect, ["code"] = code, ["code_verifier"] = verifier
    };

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    [GeneratedRegex("name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryToken();
}

internal static class HttpClientExtensions
{
    public static Task<HttpResponseMessage> PostAsJsonAsyncSafe(this HttpClient client, string url, object body) =>
        client.PostAsync(url, new StringContent(System.Text.Json.JsonSerializer.Serialize(body), Encoding.UTF8, new MediaTypeHeaderValue("application/json")));
}
