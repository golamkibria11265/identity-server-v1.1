using System.Net;
using System.Text.RegularExpressions;
using IdentityServer.Application.Abstractions;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>PCI-DSS 8.4.2: administrators sign in with a second factor (authenticator app, RFC 6238 TOTP).</summary>
public partial class AdminMfaTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private async Task<(HttpClient Browser, string Next)> PasswordStepAsync(string email)
    {
        var (browser, post) = await factory.TryBrowserLoginAsync(email, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.Redirect, post.StatusCode);
        return (browser, post.Headers.Location!.OriginalString);
    }

    /// <summary>Enrols like a person: reads the key from the page, types a code, returns the recovery codes shown once.</summary>
    private async Task<(HttpClient Browser, string Key, List<string> RecoveryCodes)> EnrolAsync(string email)
    {
        var (browser, next) = await PasswordStepAsync(email);
        Assert.Contains("/Account/EnrollAuthenticator", next);
        var html = await (await browser.GetAsync(next)).Content.ReadAsStringAsync();
        var key = KeyField().Match(html).Groups[1].Value;
        var done = await (await AuthHelpers.PostCodeAsync(browser, next, html, AuthHelpers.Totp(key))).Content.ReadAsStringAsync();
        var codes = RecoveryCodeField().Matches(done).Select(m => m.Groups[1].Value).ToList();
        return (browser, key, codes);
    }

    private async Task<HttpResponseMessage> SecondStepAsync(HttpClient browser, string next, string code, bool recovery = false)
    {
        var url = recovery ? next + "&recovery=true" : next;
        var html = await (await browser.GetAsync(url)).Content.ReadAsStringAsync();
        return await AuthHelpers.PostCodeAsync(browser, next, html, code, recovery);
    }

    private async Task<bool> MfaEnabledAsync(long id) =>
        (await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserQueryService>().GetByIdAsync(id))).Value!.TwoFactorEnabled;

    [Fact]
    public async Task An_administrators_password_alone_never_opens_a_session()
    {
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        var (browser, next) = await PasswordStepAsync(admin.Email);

        Assert.Contains("/Account/EnrollAuthenticator", next);
        var panel = await browser.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Redirect, panel.StatusCode);
        Assert.Contains("/Account/Login", panel.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Enrolment_needs_a_correct_code_then_turns_mfa_on_and_shows_ten_recovery_codes_once()
    {
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        var (browser, next) = await PasswordStepAsync(admin.Email);
        var html = await (await browser.GetAsync(next)).Content.ReadAsStringAsync();
        var key = KeyField().Match(html).Groups[1].Value;

        var wrong = await (await AuthHelpers.PostCodeAsync(browser, next, html, "000000")).Content.ReadAsStringAsync();
        Assert.Contains("not valid", wrong);
        Assert.False(await MfaEnabledAsync(admin.Id));

        var page = await browser.GetAsync(next);
        var right = await (await AuthHelpers.PostCodeAsync(browser, next, await page.Content.ReadAsStringAsync(), AuthHelpers.Totp(key))).Content.ReadAsStringAsync();

        Assert.Equal(10, RecoveryCodeField().Matches(right).Count);
        Assert.True(await MfaEnabledAsync(admin.Id));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/admin")).StatusCode);
    }

    [Fact]
    public async Task Later_sign_ins_ask_for_the_current_code()
    {
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        var (_, key, _) = await EnrolAsync(admin.Email);

        var (browser, next) = await PasswordStepAsync(admin.Email);
        Assert.Contains("/Account/LoginWith2fa", next);

        var wrong = await SecondStepAsync(browser, next, "123456");
        Assert.Equal(HttpStatusCode.OK, wrong.StatusCode);
        Assert.Contains("not valid", await wrong.Content.ReadAsStringAsync());

        var right = await SecondStepAsync(browser, next, AuthHelpers.Totp(key));
        Assert.Equal(HttpStatusCode.Redirect, right.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/admin")).StatusCode);
    }

    [Fact]
    public async Task A_recovery_code_works_exactly_once()
    {
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        var (_, _, codes) = await EnrolAsync(admin.Email);
        var code = codes[0];

        var (first, next1) = await PasswordStepAsync(admin.Email);
        Assert.Equal(HttpStatusCode.Redirect, (await SecondStepAsync(first, next1, code, recovery: true)).StatusCode);

        var (second, next2) = await PasswordStepAsync(admin.Email);
        var reused = await SecondStepAsync(second, next2, code, recovery: true);
        Assert.Equal(HttpStatusCode.OK, reused.StatusCode);
        Assert.Contains("already used", await reused.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Wrong_codes_lock_the_account_like_wrong_passwords()
    {
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        var (_, key, _) = await EnrolAsync(admin.Email);
        var (browser, next) = await PasswordStepAsync(admin.Email);

        for (var i = 0; i < 5; i++)
        {
            await SecondStepAsync(browser, next, "000000");
        }
        var locked = await SecondStepAsync(browser, next, AuthHelpers.Totp(key)); // even the right code
        Assert.Equal(HttpStatusCode.OK, locked.StatusCode);
        Assert.Contains("locked", await locked.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Re_entering_the_correct_password_does_not_reset_the_wrong_code_count()
    {
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        await EnrolAsync(admin.Email);

        // A password-holder alternating "correct password" with one bad code each time must still reach the lockout.
        for (var i = 0; i < 5; i++)
        {
            var (browser, next) = await PasswordStepAsync(admin.Email);
            await SecondStepAsync(browser, next, "000000");
        }

        var (_, post) = await factory.TryBrowserLoginAsync(admin.Email, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.OK, post.StatusCode); // locked: the form is shown again, no redirect to the code page
        Assert.Contains("locked", await post.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Ordinary_users_are_not_asked_for_a_second_factor()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var (_, next) = await PasswordStepAsync(user.Email);
        Assert.DoesNotContain("/Account/LoginWith2fa", next);
        Assert.DoesNotContain("/Account/EnrollAuthenticator", next);
    }

    [Fact]
    public async Task Id_tokens_report_how_the_user_authenticated()
    {
        var (clientId, secret) = await factory.RegisterClientAsync(["authorization_code"], ["openid", "profile"], [AuthHelpers.CallbackUri]);
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        var user = await factory.CreateUserAsync(roles: ["user"]);

        var adminToken = await factory.SignInWithCodeAsync(clientId, secret, admin.Email, ApiFactory.StrongPassword, "openid profile");
        var userToken = await factory.SignInWithCodeAsync(clientId, secret, user.Email, ApiFactory.StrongPassword, "openid profile");

        var adminAmr = TestHelpers.JwtPayload(adminToken.GetProperty("id_token").GetString()!).GetProperty("amr").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Contains("pwd", adminAmr);
        Assert.Contains("otp", adminAmr);
        Assert.Contains("mfa", adminAmr);

        var userAmr = TestHelpers.JwtPayload(userToken.GetProperty("id_token").GetString()!).GetProperty("amr");
        var methods = userAmr.ValueKind == System.Text.Json.JsonValueKind.Array ? userAmr.EnumerateArray().Select(e => e.GetString()).ToList() : [userAmr.GetString()];
        Assert.Equal(["pwd"], methods);
    }

    [Fact]
    public async Task The_super_administrator_can_reset_a_lost_authenticator_and_the_user_enrols_again()
    {
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        await EnrolAsync(admin.Email);
        Assert.True(await MfaEnabledAsync(admin.Id));

        var token = await factory.LoginSuperAdminAsync();
        var reset = await factory.CreateClient().SendAsync(TestHelpers.Json(HttpMethod.Post, $"/api/v1/users/{admin.Id}/mfa/reset", null, token));
        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        Assert.False(await MfaEnabledAsync(admin.Id));

        var (_, next) = await PasswordStepAsync(admin.Email);
        Assert.Contains("/Account/EnrollAuthenticator", next);
    }

    [Fact]
    public async Task An_administrator_cannot_reset_another_administrators_mfa()
    {
        var target = await factory.CreateUserAsync(roles: ["admin"]);
        var actor = await factory.SignedInAsync("admin");

        var response = await factory.CreateClient().SendAsync(TestHelpers.Json(HttpMethod.Post, $"/api/v1/users/{target.Id}/mfa/reset", null, actor.Token));

        Assert.True(response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound, response.StatusCode.ToString());
    }

    [Fact]
    public async Task The_code_page_cannot_be_used_without_first_entering_the_password()
    {
        var anonymous = factory.CreateClient(new() { AllowAutoRedirect = false });

        var response = await anonymous.GetAsync("/Account/LoginWith2fa?returnUrl=%2Fadmin");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("/Account/Login", response.Headers.Location!.OriginalString);
    }

    [GeneratedRegex("id=\"authenticator-key\" data-key=\"([A-Z2-7]+)\"")]
    private static partial Regex KeyField();

    [GeneratedRegex("<code class=\"recovery-code\">([^<]+)</code>")]
    private static partial Regex RecoveryCodeField();
}
