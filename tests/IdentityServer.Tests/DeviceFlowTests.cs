using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdentityServer.Application.Common;

namespace IdentityServer.Tests;

/// <summary>RFC 8628 device authorization grant, end to end: device asks for a code, the user approves it in a browser.</summary>
public partial class DeviceFlowTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private async Task<(string ClientId, JsonElement Device)> StartAsync()
    {
        var (id, _) = await factory.RegisterClientAsync([AppGrantTypes.DeviceCode, "refresh_token"], ["openid", "profile", "offline_access"], type: "public");
        var response = await _client.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = id, ["scope"] = "openid profile offline_access"
        }));
        var body = await response.ReadJsonAsync();
        Assert.True(response.IsSuccessStatusCode, body.ToString());
        return (id, body);
    }

    private Task<HttpResponseMessage> PollAsync(string clientId, string deviceCode) => _client.RequestTokenAsync(new()
    {
        ["grant_type"] = AppGrantTypes.DeviceCode, ["client_id"] = clientId, ["device_code"] = deviceCode
    });

    private static async Task<HttpResponseMessage> DecideAsync(HttpClient browser, string verificationUriComplete, string decision)
    {
        var html = await (await browser.GetAsync(new Uri(verificationUriComplete).PathAndQuery)).Content.ReadAsStringAsync();
        Assert.Contains("Allow this device?", html);
        var token = AuthHelpers.AntiforgeryToken().Match(html).Groups[1].Value;
        var userCode = UserCodeField().Match(html).Groups[1].Value;
        return await browser.PostAsync("/connect/verify", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token, ["user_code"] = userCode, ["decision"] = decision
        }));
    }

    [Fact]
    public async Task The_device_endpoint_returns_the_rfc8628_fields()
    {
        var (_, device) = await StartAsync();

        foreach (var field in new[] { "device_code", "user_code", "verification_uri", "verification_uri_complete", "expires_in" })
        {
            Assert.True(device.TryGetProperty(field, out _), $"missing {field}: {device}");
        }
        Assert.EndsWith("/connect/verify", device.GetProperty("verification_uri").GetString());
    }

    [Fact]
    public async Task A_device_gets_tokens_once_the_user_approves_the_code()
    {
        var user = await factory.CreateUserAsync();
        var (clientId, device) = await StartAsync();
        var deviceCode = device.GetProperty("device_code").GetString()!;

        var pending = await PollAsync(clientId, deviceCode);
        Assert.Equal(HttpStatusCode.BadRequest, pending.StatusCode);
        Assert.Equal("authorization_pending", (await pending.ReadJsonAsync()).GetProperty("error").GetString());

        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var decided = await DecideAsync(browser, device.GetProperty("verification_uri_complete").GetString()!, "approve");
        Assert.Equal(HttpStatusCode.Redirect, decided.StatusCode);
        Assert.Contains("done=true", decided.Headers.Location!.OriginalString);

        var granted = await PollAsync(clientId, deviceCode);
        var tokens = await granted.ReadJsonAsync();
        Assert.True(granted.StatusCode == HttpStatusCode.OK, tokens.ToString());
        Assert.True(tokens.TryGetProperty("id_token", out _));
        Assert.True(tokens.TryGetProperty("refresh_token", out _));
        Assert.Equal(user.Id.ToString(), TestHelpers.JwtPayload(tokens.GetProperty("access_token").GetString()!).GetProperty("sub").GetString());
    }

    [Fact]
    public async Task A_denied_code_gives_the_device_access_denied()
    {
        var user = await factory.CreateUserAsync();
        var (clientId, device) = await StartAsync();
        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);

        await DecideAsync(browser, device.GetProperty("verification_uri_complete").GetString()!, "deny");

        var response = await PollAsync(clientId, device.GetProperty("device_code").GetString()!);
        Assert.Equal("access_denied", (await response.ReadJsonAsync()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task An_invalid_code_is_reported_on_the_page()
    {
        var browser = await factory.BrowserLoginAsync((await factory.CreateUserAsync()).Email, ApiFactory.StrongPassword);

        var html = await (await browser.GetAsync("/connect/verify?user_code=WRONG-CODE")).Content.ReadAsStringAsync();

        Assert.Contains("not valid or has expired", html);
        Assert.DoesNotContain("Allow this device?", html);
    }

    [Fact]
    public async Task The_verification_page_requires_a_signed_in_user()
    {
        var anonymous = factory.CreateClient(new() { AllowAutoRedirect = false });

        var response = await anonymous.GetAsync("/connect/verify?user_code=ABCD-EFGH");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("/Account/Login", response.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_client_without_the_device_grant_cannot_start_a_device_flow()
    {
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["read"]);

        var response = await _client.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = id, ["client_secret"] = secret, ["scope"] = "read"
        }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("unauthorized_client", (await response.ReadJsonAsync()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Discovery_advertises_the_device_endpoint_and_grant()
    {
        var doc = await (await _client.GetAsync("/.well-known/openid-configuration")).ReadJsonAsync();

        Assert.EndsWith("/connect/device", doc.GetProperty("device_authorization_endpoint").GetString());
        Assert.Contains(AppGrantTypes.DeviceCode, doc.GetProperty("grant_types_supported").EnumerateArray().Select(e => e.GetString()));
    }

    [GeneratedRegex("name=\"user_code\" value=\"([^\"]+)\"")]
    private static partial Regex UserCodeField();
}
