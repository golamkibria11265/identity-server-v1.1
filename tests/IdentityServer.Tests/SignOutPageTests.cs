using System.Net;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>
/// The browser's Back button re-requests Account pages while the session is still active. Those pages must neither claim
/// "you are signed out" when the session is live, nor show the current user's identity on the sign-in screens.
/// </summary>
public class SignOutPageTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Fact]
    public async Task Logout_page_opened_while_signed_in_asks_to_confirm_and_does_not_claim_the_session_ended()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);

        var html = await (await browser.GetAsync("/Account/Logout")).Content.ReadAsStringAsync();

        Assert.DoesNotContain("You are signed out", html);
        Assert.Contains("Sign out?", html);
        Assert.DoesNotContain(ApiFactory.SuperAdminEmail, html);
        Assert.DoesNotContain("Super administrator", html);          // no console shell / identity on this page
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/admin")).StatusCode); // and the session was not ended by a GET
    }

    [Fact]
    public async Task Signing_out_ends_the_session_and_the_confirmation_page_says_so()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var page = await (await browser.GetAsync("/admin")).Content.ReadAsStringAsync();
        var token = AuthHelpers.AntiforgeryToken().Match(page).Groups[1].Value;

        var post = await browser.PostAsync("/Account/Logout", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token
        }));
        Assert.Equal(HttpStatusCode.Redirect, post.StatusCode);

        var after = await (await browser.GetAsync("/Account/Logout")).Content.ReadAsStringAsync();
        Assert.Contains("You are signed out", after);
        Assert.DoesNotContain("Super administrator", after);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync("/admin")).StatusCode); // sent to the login page
    }

    [Fact]
    public async Task Login_page_opened_while_signed_in_goes_on_to_the_console_without_showing_the_user()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);

        var response = await browser.GetAsync("/Account/Login?ReturnUrl=%2Fadmin");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/admin", response.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Login_page_never_redirects_to_an_external_address_when_signed_in()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);

        var response = await browser.GetAsync("/Account/Login?ReturnUrl=" + Uri.EscapeDataString("https://evil.test/steal"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/admin", response.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Reauthentication_requests_still_show_the_login_form_to_a_signed_in_user()
    {
        // prompt=login / max_age send an authenticated user to the login page on purpose: skipping the form would defeat them.
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var authorize = Uri.EscapeDataString("/connect/authorize?client_id=x&max_age=1");

        var response = await browser.GetAsync("/Account/Login?ReturnUrl=" + authorize);
        var html = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Welcome back", html);
        Assert.DoesNotContain("Super administrator", html);
    }

    [Fact]
    public async Task Anonymous_visitors_still_get_the_login_form()
    {
        var response = await factory.CreateClient(new() { AllowAutoRedirect = false }).GetAsync("/Account/Login");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Welcome back", await response.Content.ReadAsStringAsync());
    }
}
