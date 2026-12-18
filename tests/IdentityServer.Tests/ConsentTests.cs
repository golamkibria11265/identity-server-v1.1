using System.Net;
using System.Text.RegularExpressions;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>Third-party applications (RequireConsent): the user approves what the application receives, once.</summary>
public partial class ConsentTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private async Task<(string ClientId, string Secret)> RegisterThirdPartyAsync(bool requireConsent = true)
    {
        var clientId = "tp-" + ApiFactory.Unique();
        var result = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId, DisplayName = "Acme Budget App", ClientType = "confidential", GrantTypes = ["authorization_code"],
            Scopes = ["openid", "profile"], RedirectUris = [AuthHelpers.CallbackUri], RequireConsent = requireConsent
        }));
        Assert.True(result.Succeeded, result.Error?.Message);
        return (clientId, result.Value!.ClientSecret!);
    }

    private static string Authorize(string clientId, string challenge, string extra = "") =>
        AuthHelpers.AuthorizeUrl(clientId, AuthHelpers.CallbackUri, "openid profile", challenge, state: "st1") + extra;

    [GeneratedRegex("name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"")]
    private static partial Regex Antiforgery();

    [GeneratedRegex("name=\"Ticket\" value=\"([^\"]+)\"")]
    private static partial Regex TicketField();

    /// <summary>Opens the consent page and submits a decision; returns the response to that submission.</summary>
    private static async Task<HttpResponseMessage> DecideAsync(HttpClient browser, Uri consentLocation, string decision, string? ticketOverride = null)
    {
        var page = await (await browser.GetAsync(consentLocation)).Content.ReadAsStringAsync();
        return await browser.PostAsync(consentLocation, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = Antiforgery().Match(page).Groups[1].Value,
            ["Ticket"] = ticketOverride ?? System.Web.HttpUtility.HtmlDecode(TicketField().Match(page).Groups[1].Value),
            ["decision"] = decision
        }));
    }

    private static Uri Absolute(HttpResponseMessage response) =>
        response.Headers.Location!.IsAbsoluteUri ? response.Headers.Location : new Uri(new Uri("http://localhost"), response.Headers.Location);

    [Fact]
    public async Task A_third_party_application_sends_the_user_to_the_consent_page_and_the_page_names_it_and_its_permissions()
    {
        var (clientId, _) = await RegisterThirdPartyAsync();
        var browser = await factory.BrowserLoginAsync((await factory.CreateUserAsync()).Email, ApiFactory.StrongPassword);
        var (_, challenge) = AuthHelpers.Pkce();

        var authorize = await browser.GetAsync(Authorize(clientId, challenge));

        Assert.StartsWith("/connect/consent?ticket=", authorize.Headers.Location!.OriginalString);
        var page = await (await browser.GetAsync(Absolute(authorize))).Content.ReadAsStringAsync();
        Assert.Contains("Acme Budget App", page);
        Assert.Contains("Know who you are", page);
        Assert.Contains("See your name and username", page);
    }

    [Fact]
    public async Task Approving_completes_the_sign_in_and_is_remembered_for_the_next_one()
    {
        var (clientId, secret) = await RegisterThirdPartyAsync();
        var browser = await factory.BrowserLoginAsync((await factory.CreateUserAsync()).Email, ApiFactory.StrongPassword);
        var (verifier, challenge) = AuthHelpers.Pkce();

        var consent = Absolute(await browser.GetAsync(Authorize(clientId, challenge)));
        var allowed = await DecideAsync(browser, consent, "allow");
        Assert.Equal(HttpStatusCode.Redirect, allowed.StatusCode);

        var back = await browser.GetAsync(Absolute(allowed)); // the authorization request, now approved
        var code = System.Web.HttpUtility.ParseQueryString(back.Headers.Location!.Query)["code"];
        Assert.False(string.IsNullOrEmpty(code), "expected a code: " + back.Headers.Location);
        Assert.True((await _client.RequestTokenAsync(AuthHelpers.CodeForm(clientId, secret, AuthHelpers.CallbackUri, code!, verifier))).IsSuccessStatusCode);

        // Next time: no question.
        var (_, challenge2) = AuthHelpers.Pkce();
        var again = await browser.GetAsync(Authorize(clientId, challenge2));
        Assert.Contains("code=", again.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Denying_tells_the_application_access_was_denied_with_its_state()
    {
        var (clientId, _) = await RegisterThirdPartyAsync();
        var browser = await factory.BrowserLoginAsync((await factory.CreateUserAsync()).Email, ApiFactory.StrongPassword);
        var (_, challenge) = AuthHelpers.Pkce();

        var consent = Absolute(await browser.GetAsync(Authorize(clientId, challenge)));
        var denied = await DecideAsync(browser, consent, "deny");

        var location = denied.Headers.Location!.OriginalString;
        Assert.StartsWith(AuthHelpers.CallbackUri, location);
        var query = System.Web.HttpUtility.ParseQueryString(denied.Headers.Location.Query);
        Assert.Equal("access_denied", query["error"]);
        Assert.Equal("st1", query["state"]);
        Assert.Null(query["code"]);

        // and nothing was remembered
        var (_, again) = AuthHelpers.Pkce();
        Assert.StartsWith("/connect/consent", (await browser.GetAsync(Authorize(clientId, again))).Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task prompt_none_without_consent_reports_consent_required_instead_of_asking()
    {
        var (clientId, _) = await RegisterThirdPartyAsync();
        var browser = await factory.BrowserLoginAsync((await factory.CreateUserAsync()).Email, ApiFactory.StrongPassword);
        var (_, challenge) = AuthHelpers.Pkce();

        var response = await browser.GetAsync(Authorize(clientId, challenge, "&prompt=none"));

        Assert.Equal("consent_required", System.Web.HttpUtility.ParseQueryString(response.Headers.Location!.Query)["error"]);
    }

    [Fact]
    public async Task prompt_consent_asks_again_and_does_not_loop()
    {
        var (clientId, _) = await RegisterThirdPartyAsync();
        var browser = await factory.BrowserLoginAsync((await factory.CreateUserAsync()).Email, ApiFactory.StrongPassword);
        var (_, c1) = AuthHelpers.Pkce();
        await DecideAsync(browser, Absolute(await browser.GetAsync(Authorize(clientId, c1))), "allow");

        var (_, c2) = AuthHelpers.Pkce();
        var asked = await browser.GetAsync(Authorize(clientId, c2, "&prompt=consent"));
        Assert.StartsWith("/connect/consent", asked.Headers.Location!.OriginalString);

        var allowed = await DecideAsync(browser, Absolute(asked), "allow");
        Assert.DoesNotContain("prompt=consent", allowed.Headers.Location!.OriginalString);
        var back = await browser.GetAsync(Absolute(allowed));
        Assert.Contains("code=", back.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_consent_ticket_cannot_be_used_by_another_user_or_edited()
    {
        var (clientId, _) = await RegisterThirdPartyAsync();
        var alice = await factory.CreateUserAsync();
        var bob = await factory.CreateUserAsync();
        var aliceBrowser = await factory.BrowserLoginAsync(alice.Email, ApiFactory.StrongPassword);
        var bobBrowser = await factory.BrowserLoginAsync(bob.Email, ApiFactory.StrongPassword);
        var (_, challenge) = AuthHelpers.Pkce();

        var aliceConsent = Absolute(await aliceBrowser.GetAsync(Authorize(clientId, challenge)));

        // Bob opens Alice's link: refused.
        var stolen = await bobBrowser.GetAsync(aliceConsent);
        Assert.Contains("not valid or has expired", await stolen.Content.ReadAsStringAsync());

        // A tampered ticket is refused for Alice too.
        var tampered = await DecideAsync(aliceBrowser, aliceConsent, "allow", ticketOverride: "CfDJ8-not-a-real-ticket");
        Assert.Equal(HttpStatusCode.OK, tampered.StatusCode);
        Assert.Contains("not valid or has expired", await tampered.Content.ReadAsStringAsync());

        var (_, again) = AuthHelpers.Pkce();
        Assert.StartsWith("/connect/consent", (await aliceBrowser.GetAsync(Authorize(clientId, again))).Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task A_first_party_application_is_never_asked()
    {
        var (clientId, _) = await RegisterThirdPartyAsync(requireConsent: false);
        var browser = await factory.BrowserLoginAsync((await factory.CreateUserAsync()).Email, ApiFactory.StrongPassword);
        var (_, challenge) = AuthHelpers.Pkce();

        var response = await browser.GetAsync(Authorize(clientId, challenge));

        Assert.Contains("code=", response.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Consent_can_only_be_required_for_the_authorization_code_grant()
    {
        var result = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = "tp-" + ApiFactory.Unique(), DisplayName = "Service", ClientType = "confidential", GrantTypes = ["client_credentials"],
            Scopes = ["read"], RequireConsent = true
        }));

        Assert.False(result.Succeeded);
        Assert.Contains(result.Error!.Details!, d => d.Contains("Consent only applies"));
    }
}
