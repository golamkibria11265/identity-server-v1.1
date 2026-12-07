using System.Net;
using System.Text.RegularExpressions;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace IdentityServer.Tests;

/// <summary>
/// Production hardening of two-step sign-in: a code works only once (RFC 6238 section 5.2 / PCI-DSS 8.5.1), the authenticator key
/// and recovery codes are encrypted at rest, turning it on needs the password, and the user is told about every change.
/// </summary>
public partial class TwoFactorHardeningTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private const string Page = "/Account/Security";
    private const string Prefix = "dp1:";
    private const string InternalProvider = "[AspNetUserStore]";

    [GeneratedRegex("id=\"authenticator-key\" data-key=\"([A-Z2-7]+)\"")]
    private static partial Regex KeyField();

    [GeneratedRegex("<code class=\"recovery-code\">([^<]+)</code>")]
    private static partial Regex RecoveryCodeField();

    // ---- helpers ----

    private static async Task<(string Html, string Token)> GetPageAsync(HttpClient browser)
    {
        var response = await browser.GetAsync(Page);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var html = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
        return (html, AuthHelpers.AntiforgeryToken().Match(html).Groups[1].Value);
    }

    private static async Task<string> PostAsync(HttpClient browser, string handler, string token, params (string Key, string Value)[] fields)
    {
        var form = new Dictionary<string, string> { ["__RequestVerificationToken"] = token };
        foreach (var (key, value) in fields) form[key] = value;
        var response = await browser.PostAsync($"{Page}?handler={handler}", new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    /// <summary>Turns two-step sign-in on through the page like a person would.</summary>
    private static async Task<(string Key, List<string> Codes)> EnableAsync(HttpClient browser)
    {
        var (html, token) = await GetPageAsync(browser);
        var key = KeyField().Match(html).Groups[1].Value;
        var result = await PostAsync(browser, "Enable", token, ("Password", ApiFactory.StrongPassword), ("Code", AuthHelpers.Totp(key)));
        return (key, RecoveryCodeField().Matches(result).Select(m => m.Groups[1].Value).ToList());
    }

    private async Task<(long Id, string Email, string Key)> UserWithTwoFactorAsync()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var (key, _) = await EnableAsync(browser);
        return (user.Id, user.Email, key);
    }

    /// <summary>Password step, then the second step with <paramref name="code"/>; true when the sign-in completed.</summary>
    private async Task<bool> SecondStepSucceedsAsync(string email, string code)
    {
        var (browser, post) = await factory.TryBrowserLoginAsync(email, ApiFactory.StrongPassword);
        var next = post.Headers.Location!.OriginalString;
        Assert.Contains("/Account/LoginWith2fa", next);
        var html = await (await browser.GetAsync(next)).Content.ReadAsStringAsync();
        var response = await AuthHelpers.PostCodeAsync(browser, next, html, code);
        return response.StatusCode == HttpStatusCode.Redirect;
    }

    // ---- 1. one-time codes ----

    [Fact]
    public async Task A_code_that_was_already_used_is_refused_even_though_it_is_still_inside_its_time_window()
    {
        var (_, email, key) = await UserWithTwoFactorAsync();
        var code = AuthHelpers.Totp(key);

        Assert.True(await SecondStepSucceedsAsync(email, code));
        Assert.False(await SecondStepSucceedsAsync(email, code)); // replay of the very same code
        Assert.True(await SecondStepSucceedsAsync(email, AuthHelpers.Totp(key))); // a fresh one still works
    }

    [Fact]
    public async Task A_code_older_than_the_last_one_used_is_refused()
    {
        var (_, email, key) = await UserWithTwoFactorAsync();
        var older = AuthHelpers.Totp(key);
        var newer = AuthHelpers.Totp(key);

        Assert.True(await SecondStepSucceedsAsync(email, newer));
        Assert.False(await SecondStepSucceedsAsync(email, older));
    }

    [Fact]
    public async Task The_code_used_to_turn_it_on_cannot_be_used_again_to_sign_in()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var (html, token) = await GetPageAsync(browser);
        var key = KeyField().Match(html).Groups[1].Value;
        var code = AuthHelpers.Totp(key);
        await PostAsync(browser, "Enable", token, ("Password", ApiFactory.StrongPassword), ("Code", code));

        Assert.False(await SecondStepSucceedsAsync(user.Email, code));
    }

    // ---- 2. encrypted at rest ----

    [Fact]
    public async Task The_authenticator_key_and_recovery_codes_are_stored_encrypted_and_still_work()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var (key, codes) = await EnableAsync(browser);
        Assert.Equal(10, codes.Count);

        var stored = await factory.WithServiceAsync(async sp => await sp.GetRequiredService<DotNetContext>().UserTokens
            .Where(t => t.UserId == user.Id && t.LoginProvider == InternalProvider).ToListAsync());
        var rawKey = stored.Single(t => t.Name == "AuthenticatorKey").Value!;
        var rawCodes = stored.Single(t => t.Name == "RecoveryCodes").Value!;
        Assert.StartsWith(Prefix, rawKey);
        Assert.StartsWith(Prefix, rawCodes);
        Assert.DoesNotContain(key, rawKey);
        Assert.All(codes, c => Assert.DoesNotContain(c, rawCodes));

        // Reading goes through the store, so everything keeps working: the key, the count, and redeeming a code once.
        await factory.WithServiceAsync(async sp =>
        {
            var users = sp.GetRequiredService<UserManager<AspNetUser>>();
            var entity = (await users.FindByIdAsync(user.Id.ToString()))!;
            Assert.Equal(key, await users.GetAuthenticatorKeyAsync(entity));
            Assert.Equal(10, await users.CountRecoveryCodesAsync(entity));
            Assert.True((await users.RedeemTwoFactorRecoveryCodeAsync(entity, codes[0])).Succeeded);
            Assert.False((await users.RedeemTwoFactorRecoveryCodeAsync(entity, codes[0])).Succeeded);
            Assert.Equal(9, await users.CountRecoveryCodesAsync(entity));
            return 0;
        });
    }

    [Fact]
    public async Task Secrets_stored_in_plain_text_by_an_earlier_version_still_work_and_are_encrypted_at_startup()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        const string legacyKey = "JBSWY3DPEHPK3PXP";
        await factory.WithServiceAsync(async sp =>
        {
            var db = sp.GetRequiredService<DotNetContext>();
            db.UserTokens.Add(new IdentityUserToken<long> { UserId = user.Id, LoginProvider = InternalProvider, Name = "AuthenticatorKey", Value = legacyKey });
            db.UserTokens.Add(new IdentityUserToken<long> { UserId = user.Id, LoginProvider = InternalProvider, Name = "RecoveryCodes", Value = "aaaaa-bbbbb;ccccc-ddddd" });
            await db.SaveChangesAsync();
            return 0;
        });

        // Before the upgrade: readable as they are.
        await factory.WithServiceAsync(async sp =>
        {
            var users = sp.GetRequiredService<UserManager<AspNetUser>>();
            var entity = (await users.FindByIdAsync(user.Id.ToString()))!;
            Assert.Equal(legacyKey, await users.GetAuthenticatorKeyAsync(entity));
            Assert.Equal(2, await users.CountRecoveryCodesAsync(entity));
            return 0;
        });

        await factory.WithServiceAsync(async sp =>
        {
            var seeder = sp.GetServices<IDataSeeder>().Single(s => s.GetType().Name == "MfaSecretUpgradeSeeder");
            await seeder.SeedAsync(CancellationToken.None);
            return 0;
        });

        await factory.WithServiceAsync(async sp =>
        {
            var raw = await sp.GetRequiredService<DotNetContext>().UserTokens
                .Where(t => t.UserId == user.Id && t.LoginProvider == InternalProvider).ToListAsync();
            Assert.All(raw, t => Assert.StartsWith(Prefix, t.Value));
            var users = sp.GetRequiredService<UserManager<AspNetUser>>();
            var entity = (await users.FindByIdAsync(user.Id.ToString()))!;
            Assert.Equal(legacyKey, await users.GetAuthenticatorKeyAsync(entity));
            Assert.True((await users.RedeemTwoFactorRecoveryCodeAsync(entity, "aaaaa-bbbbb")).Succeeded);
            Assert.Equal(1, await users.CountRecoveryCodesAsync(entity));
            return 0;
        });
    }

    // ---- 3. re-authentication to turn it on ----

    [Fact]
    public async Task Turning_it_on_needs_the_password_as_well_as_the_code()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var (html, token) = await GetPageAsync(browser);
        var key = KeyField().Match(html).Groups[1].Value;

        var noPassword = await PostAsync(browser, "Enable", token, ("Code", AuthHelpers.Totp(key)));
        Assert.Contains("password is not correct", noPassword);
        var wrongPassword = await PostAsync(browser, "Enable", token, ("Password", "Wrong-Passw0rd!1"), ("Code", AuthHelpers.Totp(key)));
        Assert.Contains("password is not correct", wrongPassword);
        Assert.False(await IsOnAsync(user.Id));

        var ok = await PostAsync(browser, "Enable", token, ("Password", ApiFactory.StrongPassword), ("Code", AuthHelpers.Totp(key)));
        Assert.Contains("recovery-code", ok);
        Assert.True(await IsOnAsync(user.Id));
    }

    [Fact]
    public async Task Wrong_passwords_while_turning_it_on_count_towards_the_lockout()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var (html, token) = await GetPageAsync(browser);
        var key = KeyField().Match(html).Groups[1].Value;

        for (var i = 0; i < 5; i++)
        {
            await PostAsync(browser, "Enable", token, ("Password", "Wrong-Passw0rd!1"), ("Code", "000000"));
        }
        var locked = await PostAsync(browser, "Enable", token, ("Password", ApiFactory.StrongPassword), ("Code", AuthHelpers.Totp(key)));
        Assert.Contains("locked", locked);
        Assert.False(await IsOnAsync(user.Id));
    }

    private Task<bool> IsOnAsync(long id) => factory.WithServiceAsync(async sp =>
    {
        var users = sp.GetRequiredService<UserManager<AspNetUser>>();
        return await users.GetTwoFactorEnabledAsync((await users.FindByIdAsync(id.ToString()))!);
    });

    // ---- 4. notifications ----

    [Fact]
    public async Task The_user_is_told_when_two_step_sign_in_is_turned_on_changed_and_turned_off()
    {
        var recorder = factory.Notifier;
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);

        var (key, _) = await EnableAsync(browser);
        var (_, token) = await GetPageAsync(browser);
        await PostAsync(browser, "RecoveryCodes", token, ("Code", AuthHelpers.Totp(key)));
        await PostAsync(browser, "Disable", token, ("Password", ApiFactory.StrongPassword), ("Code", AuthHelpers.Totp(key))); // the first recovery codes were replaced above

        Assert.Equal(
            [SecurityNotice.TwoFactorEnabled, SecurityNotice.RecoveryCodesRegenerated, SecurityNotice.TwoFactorDisabled],
            recorder.Notices.Where(n => n.UserId == user.Id).Select(n => n.Notice).ToArray());
    }

    [Fact]
    public async Task The_user_is_told_when_an_administrator_resets_their_two_step_sign_in()
    {
        var recorder = factory.Notifier;
        var (id, _, _) = await UserWithTwoFactorAsync();
        var token = await factory.LoginSuperAdminAsync();

        var reset = await factory.CreateClient().SendAsync(TestHelpers.Json(HttpMethod.Post, $"/api/v1/users/{id}/mfa/reset", null, token));

        Assert.True(reset.IsSuccessStatusCode, await reset.Content.ReadAsStringAsync());
        Assert.Contains((id, SecurityNotice.TwoFactorResetByAdministrator), recorder.Notices);
    }

    [Fact]
    public async Task A_failing_notification_gateway_never_blocks_the_security_change()
    {
        factory.Notifier.Fail = true;
        var user = await factory.CreateUserAsync(roles: ["user"]);
        try
        {
            var browser = await factory.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);

            var (_, codes) = await EnableAsync(browser);

            Assert.Equal(10, codes.Count);
            Assert.True(await IsOnAsync(user.Id));
        }
        finally
        {
            factory.Notifier.Fail = false;
        }
    }
}
