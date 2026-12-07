using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>Opt-in two-step sign-in with a QR code, hosted at /Account/Security. Every step is driven like a browser would.</summary>
public partial class TwoFactorSelfServiceTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private const string Page = "/Account/Security";

    [GeneratedRegex("data-key=\"([^\"]+)\"")]
    private static partial Regex KeyField();

    [GeneratedRegex("data:image/svg\\+xml;base64,([A-Za-z0-9+/=]+)")]
    private static partial Regex QrImage();

    [GeneratedRegex("<code class=\"recovery-code\">([^<]+)</code>")]
    private static partial Regex RecoveryCode();

    private static async Task<(string Html, string Token)> GetPageAsync(HttpClient browser)
    {
        var response = await browser.GetAsync(Page);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var html = System.Net.WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync()); // Razor encodes "+" in attributes
        return (html, AuthHelpers.AntiforgeryToken().Match(html).Groups[1].Value);
    }

    private static async Task<(HttpStatusCode Status, string Html)> PostAsync(HttpClient browser, string handler, string token, params (string Key, string Value)[] fields)
    {
        var form = new Dictionary<string, string> { ["__RequestVerificationToken"] = token };
        foreach (var (key, value) in fields) form[key] = value;
        var response = await browser.PostAsync($"{Page}?handler={handler}", new FormUrlEncodedContent(form));
        var body = System.Net.WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode} {body}");
        return (response.StatusCode, body);
    }

    private async Task<bool> TwoFactorEnabledAsync(long userId) => await factory.WithServiceAsync(async sp =>
        await sp.GetRequiredService<UserManager<AspNetUser>>().GetTwoFactorEnabledAsync((await sp.GetRequiredService<UserManager<AspNetUser>>().FindByIdAsync(userId.ToString()))!));

    private async Task<(long Id, string Email, HttpClient Browser)> NewUserSignedInAsync()
    {
        var user = await factory.CreateUserAsync(roles: [AppRoles.User]);
        return (user.Id, user.Email, await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword));
    }

    /// <summary>Turns two-step sign-in on through the page; returns the key and the recovery codes shown.</summary>
    private async Task<(string Key, List<string> Codes)> EnableAsync(HttpClient browser)
    {
        var (html, token) = await GetPageAsync(browser);
        var key = KeyField().Match(html).Groups[1].Value;
        var (status, result) = await PostAsync(browser, "Enable", token, ("Password", ApiFactory.StrongPassword), ("Code", AuthHelpers.Totp(key)));
        Assert.Equal(HttpStatusCode.OK, status);
        var codes = RecoveryCode().Matches(result).Select(m => m.Groups[1].Value).ToList();
        return (key, codes);
    }

    [Fact]
    public async Task The_page_needs_a_signed_in_user()
    {
        var anonymous = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var response = await anonymous.GetAsync(Page);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("/Account/Login", response.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Setup_shows_a_scannable_qr_code_and_the_manual_key_without_turning_anything_on()
    {
        var (id, _, browser) = await NewUserSignedInAsync();
        var (html, _) = await GetPageAsync(browser);

        var qr = QrImage().Match(html);
        Assert.True(qr.Success, "the page must show the QR code as an inline image");
        var svg = Encoding.UTF8.GetString(Convert.FromBase64String(qr.Groups[1].Value));
        Assert.StartsWith("<svg", svg.TrimStart());
        Assert.Contains("<svg", svg);
        Assert.False(string.IsNullOrEmpty(KeyField().Match(html).Groups[1].Value), "the manual key is the fallback when scanning is not possible");
        Assert.False(await TwoFactorEnabledAsync(id));
    }

    [Fact]
    public async Task A_wrong_code_does_not_turn_it_on_and_the_right_one_does_and_keeps_the_session()
    {
        var (id, email, browser) = await NewUserSignedInAsync();
        var (html, token) = await GetPageAsync(browser);
        var key = KeyField().Match(html).Groups[1].Value;

        var wrong = await PostAsync(browser, "Enable", token, ("Password", ApiFactory.StrongPassword), ("Code", "000000"));
        Assert.Contains("not valid", wrong.Html);
        Assert.False(await TwoFactorEnabledAsync(id));

        var (_, codes) = await EnableAsync(browser);
        Assert.Equal(10, codes.Count);
        Assert.True(await TwoFactorEnabledAsync(id));

        // The same browser session still works (the cookie was re-issued after the security stamp changed) and shows the "on" state.
        var (after, _) = await GetPageAsync(browser);
        Assert.Contains("is <strong>on</strong>", after);
        Assert.Contains(">10<", after);
        _ = key; _ = email;
    }

    [Fact]
    public async Task Once_on_the_next_sign_in_asks_for_the_code()
    {
        var (_, email, browser) = await NewUserSignedInAsync();
        await EnableAsync(browser);

        var (_, post) = await factory.TryBrowserLoginAsync(email, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.Redirect, post.StatusCode);
        Assert.Contains("/Account/LoginWith2fa", post.Headers.Location!.OriginalString);

        // And the real two-step flow completes with a current code.
        var second = await factory.BrowserLoginAsync(email, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.OK, (await second.GetAsync(Page)).StatusCode);
    }

    [Fact]
    public async Task Turning_it_off_needs_the_password_and_a_code_and_then_the_old_key_is_dead()
    {
        var (id, email, browser) = await NewUserSignedInAsync();
        var (key, codes) = await EnableAsync(browser);
        var (_, token) = await GetPageAsync(browser);

        // Wrong password, right code.
        var badPassword = await PostAsync(browser, "Disable", token, ("Password", "Wrong-Passw0rd!1"), ("Code", AuthHelpers.Totp(key)));
        Assert.Contains("not correct", badPassword.Html);
        Assert.True(await TwoFactorEnabledAsync(id));

        // Right password, wrong code.
        var badCode = await PostAsync(browser, "Disable", token, ("Password", ApiFactory.StrongPassword), ("Code", "000000"));
        Assert.Contains("not correct", badCode.Html);
        Assert.True(await TwoFactorEnabledAsync(id));

        // Right password and a recovery code (also accepted as proof).
        var off = await PostAsync(browser, "Disable", token, ("Password", ApiFactory.StrongPassword), ("Code", codes[0]));
        Assert.Contains("turned off", off.Html);
        Assert.False(await TwoFactorEnabledAsync(id));

        var newKey = await factory.WithServiceAsync(async sp =>
        {
            var users = sp.GetRequiredService<UserManager<AspNetUser>>();
            return await users.GetAuthenticatorKeyAsync((await users.FindByIdAsync(id.ToString()))!);
        });
        Assert.NotEqual(key, newKey); // the key was replaced: the old authenticator entry is useless

        var (_, post) = await factory.TryBrowserLoginAsync(email, ApiFactory.StrongPassword);
        Assert.DoesNotContain("/Account/LoginWith2fa", post.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task New_recovery_codes_need_a_current_code_and_replace_the_old_ones()
    {
        var (id, _, browser) = await NewUserSignedInAsync();
        var (key, oldCodes) = await EnableAsync(browser);
        var (_, token) = await GetPageAsync(browser);

        var rejected = await PostAsync(browser, "RecoveryCodes", token, ("Code", "000000"));
        Assert.Empty(RecoveryCode().Matches(rejected.Html));

        var fresh = await PostAsync(browser, "RecoveryCodes", token, ("Code", AuthHelpers.Totp(key)));
        var newCodes = RecoveryCode().Matches(fresh.Html).Select(m => m.Groups[1].Value).ToList();
        Assert.Equal(10, newCodes.Count);
        Assert.Empty(newCodes.Intersect(oldCodes));

        var oldStillWorks = await factory.WithServiceAsync(async sp =>
        {
            var users = sp.GetRequiredService<UserManager<AspNetUser>>();
            return (await users.RedeemTwoFactorRecoveryCodeAsync((await users.FindByIdAsync(id.ToString()))!, oldCodes[0])).Succeeded;
        });
        Assert.False(oldStillWorks);
    }

    [Fact]
    public async Task Administrators_cannot_turn_it_off()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var (html, token) = await GetPageAsync(browser);
        Assert.Contains("required for your role", html);
        Assert.DoesNotContain("handler=Disable", html);

        // A hand-made request is refused too: the rule is enforced on the server, not just hidden.
        var key = await AuthHelpers.AuthenticatorKeyAsync(factory, ApiFactory.SuperAdminEmail);
        var attempt = await PostAsync(browser, "Disable", token, ("Password", ApiFactory.SuperAdminPassword), ("Code", AuthHelpers.Totp(key)));
        Assert.Contains("cannot be turned off", attempt.Html);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(Page)).StatusCode);
    }

    [Fact]
    public async Task Posting_without_the_antiforgery_token_is_refused()
    {
        var (_, _, browser) = await NewUserSignedInAsync();
        var response = await browser.PostAsync($"{Page}?handler=Enable", new FormUrlEncodedContent(new Dictionary<string, string> { ["Code"] = "123456" }));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
