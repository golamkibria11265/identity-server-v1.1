using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>
/// Sign-in helpers so tests can act as a real super admin / admin / user, over the API or the admin panel.
/// User tokens are always obtained the standard way: interactive login + authorization code + PKCE.
/// </summary>
internal static partial class AuthHelpers
{
    public const string CallbackUri = "https://app.test/callback";

    private static readonly Dictionary<ApiFactory, (string Id, string Secret)> ConsoleClients = [];

    private static async Task<(string Id, string Secret)> ConsoleClientAsync(ApiFactory factory)
    {
        lock (ConsoleClients)
        {
            if (ConsoleClients.TryGetValue(factory, out var existing)) return existing;
        }
        // An "admin console" web application: explicitly allowed to request identity.manage for its administrators.
        var created = await factory.RegisterClientAsync(
            ["authorization_code"], ["openid", "profile", "email", "roles", "identity.manage"], [CallbackUri]);
        lock (ConsoleClients) { ConsoleClients[factory] = created; }
        return created;
    }

    /// <summary>Real browser sign-in through the admin console application; returns the bearer access token.</summary>
    public static async Task<string> LoginAsync(this ApiFactory factory, string identifier, string password, string scope = "openid profile roles identity.manage")
    {
        var (id, secret) = await ConsoleClientAsync(factory);
        var tokens = await factory.SignInWithCodeAsync(id, secret, identifier, password, scope);
        return tokens.GetProperty("access_token").GetString()!;
    }

    public static Task<string> LoginSuperAdminAsync(this ApiFactory factory) =>
        factory.LoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);

    /// <summary>Creates an account with the given role (as the system) and returns a bearer token for it.</summary>
    public static async Task<(long Id, string Email, string Token)> SignedInAsync(this ApiFactory factory, string role)
    {
        var user = await factory.CreateUserAsync(roles: [role]);
        return (user.Id, user.Email, await factory.LoginAsync(user.Email, ApiFactory.StrongPassword));
    }

    /// <summary>
    /// Full OIDC authorization-code flow with PKCE (S256): login page -> /connect/authorize -> code -> /connect/token.
    /// Returns the token response (access_token, id_token, refresh_token...).
    /// </summary>
    public static async Task<JsonElement> SignInWithCodeAsync(
        this ApiFactory factory, string clientId, string? secret, string identifier, string password, string scope, string redirect = CallbackUri)
    {
        var browser = await factory.BrowserLoginAsync(identifier, password);
        var (verifier, challenge) = Pkce();

        var authorize = await browser.GetAsync(AuthorizeUrl(clientId, redirect, scope, challenge));
        var location = authorize.Headers.Location;
        Assert.True(authorize.StatusCode == HttpStatusCode.Redirect && location is not null && location.OriginalString.StartsWith(redirect),
            $"authorize did not return to the client: {(int)authorize.StatusCode} {location}");
        var code = System.Web.HttpUtility.ParseQueryString(location!.Query)["code"];
        Assert.False(string.IsNullOrEmpty(code), $"authorize returned no code: {location}");

        var response = await factory.CreateClient().RequestTokenAsync(CodeForm(clientId, secret, redirect, code!, verifier));
        var body = await response.ReadJsonAsync();
        Assert.True(response.IsSuccessStatusCode, $"code redemption failed for {identifier}: {body}");
        return body;
    }

    public static string AuthorizeUrl(string clientId, string redirect, string scope, string? challenge, string? state = null) =>
        "/connect/authorize?" + string.Join("&", new[]
        {
            $"client_id={Uri.EscapeDataString(clientId)}",
            $"redirect_uri={Uri.EscapeDataString(redirect)}",
            "response_type=code",
            "scope=" + Uri.EscapeDataString(scope),
            challenge is null ? null : $"code_challenge={challenge}&code_challenge_method=S256",
            state is null ? null : $"state={Uri.EscapeDataString(state)}"
        }.Where(p => p is not null));

    public static Dictionary<string, string> CodeForm(string clientId, string? secret, string redirect, string code, string verifier)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["client_id"] = clientId, ["redirect_uri"] = redirect,
            ["code"] = code, ["code_verifier"] = verifier
        };
        if (!string.IsNullOrEmpty(secret)) form["client_secret"] = secret;
        return form;
    }

    public static (string Verifier, string Challenge) Pkce()
    {
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(48));
        return (verifier, Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
    }

    public static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>
    /// A browser-like client that signs in through the real login page (cookie session, antiforgery). Administrators also
    /// complete two-step sign-in like a person would: enrol an authenticator at first sign-in, then enter a TOTP code.
    /// </summary>
    public static async Task<HttpClient> BrowserLoginAsync(this WebApplicationFactory<Program> factory, string identifier, string password)
    {
        var (browser, post) = await factory.TryBrowserLoginAsync(identifier, password);
        Assert.True(post.StatusCode == HttpStatusCode.Redirect, $"login failed for {identifier}");

        var next = post.Headers.Location!.OriginalString;
        if (next.Contains("/Account/EnrollAuthenticator", StringComparison.OrdinalIgnoreCase))
        {
            var html = await (await browser.GetAsync(next)).Content.ReadAsStringAsync();
            Assert.Contains("data:image/svg&#x2B;xml;base64,", html); // the QR code is shown next to the manual key
            var key = AuthenticatorKeyField().Match(html).Groups[1].Value;
            Assert.False(string.IsNullOrEmpty(key), "the enrolment page must show the authenticator key");
            var enrolled = await PostCodeAsync(browser, next, html, Totp(key));
            Assert.Contains("recovery-code", await enrolled.Content.ReadAsStringAsync());
        }
        else if (next.Contains("/Account/LoginWith2fa", StringComparison.OrdinalIgnoreCase))
        {
            var html = await (await browser.GetAsync(next)).Content.ReadAsStringAsync();
            var verified = await PostCodeAsync(browser, next, html, Totp(await AuthenticatorKeyAsync(factory, identifier)));
            Assert.True(verified.StatusCode == HttpStatusCode.Redirect, $"second factor failed for {identifier}");
        }
        return browser;
    }

    public static Task<HttpResponseMessage> PostCodeAsync(HttpClient browser, string url, string pageHtml, string code, bool recovery = false) =>
        browser.PostAsync(url, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = AntiforgeryToken().Match(pageHtml).Groups[1].Value,
            ["Code"] = code,
            ["UseRecoveryCode"] = recovery ? "true" : "false"
        }));

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> NextStep = new();

    /// <summary>The user's authenticator key, read the way the server stores it (tests only).</summary>
    public static async Task<string> AuthenticatorKeyAsync(WebApplicationFactory<Program> factory, string identifier)
    {
        using var scope = factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.Identity.UserManager<IdentityServer.Infrastructure.Persistence.Entities.AspNetUser>>();
        var user = await users.FindByEmailAsync(identifier) ?? await users.FindByNameAsync(identifier);
        Assert.NotNull(user);
        return (await users.GetAuthenticatorKeyAsync(user!))!;
    }

    /// <summary>RFC 6238 TOTP (HMAC-SHA1, 30-second steps, 6 digits) - what an authenticator app computes from the key.</summary>
    /// <remarks>
    /// The server accepts each code once (replay guard), so without <paramref name="at"/> every call for the same key returns the
    /// code of the NEXT unused 30-second step (the test host accepts a wide window, Security:TotpWindowSteps). Pass <paramref name="at"/>
    /// to get the code of one exact moment, for example to replay it.
    /// </remarks>
    public static string Totp(string base32Key, DateTimeOffset? at = null)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
        var counter = at is { } moment
            ? moment.ToUnixTimeSeconds() / 30
            : NextStep.AddOrUpdate(base32Key, now, (_, last) => Math.Max(now, last + 1));
        var message = BitConverter.GetBytes(counter);
        if (BitConverter.IsLittleEndian) Array.Reverse(message);
        var hash = HMACSHA1.HashData(Base32Decode(base32Key), message);
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        return (binary % 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
    }

    private static byte[] Base32Decode(string input)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var bits = 0;
        var value = 0;
        var output = new List<byte>();
        foreach (var c in input.TrimEnd('=').ToUpperInvariant())
        {
            value = (value << 5) | alphabet.IndexOf(c);
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)(value >> (bits - 8)));
                bits -= 8;
            }
        }
        return output.ToArray();
    }

    [GeneratedRegex("id=\"authenticator-key\" data-key=\"([A-Z2-7]+)\"")]
    private static partial Regex AuthenticatorKeyField();

    /// <summary>Submits the login form once; a 302 means signed in, a 200 means the form was re-shown with an error.</summary>
    public static async Task<(HttpClient Browser, HttpResponseMessage Response)> TryBrowserLoginAsync(
        this WebApplicationFactory<Program> factory, string identifier, string password, HttpClient? browser = null)
    {
        browser ??= factory.CreateClient(new() { AllowAutoRedirect = false, HandleCookies = true });
        var page = await browser.GetAsync("/Account/Login?ReturnUrl=%2Fadmin");
        var token = AntiforgeryToken().Match(await page.Content.ReadAsStringAsync()).Groups[1].Value;
        Assert.False(string.IsNullOrEmpty(token), "login form must carry an antiforgery token");

        var post = await browser.PostAsync("/Account/Login?ReturnUrl=%2Fadmin", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token, ["Input.Identifier"] = identifier, ["Input.Password"] = password
        }));
        return (browser, post);
    }

    [GeneratedRegex("name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"")]
    public static partial Regex AntiforgeryToken();
}
