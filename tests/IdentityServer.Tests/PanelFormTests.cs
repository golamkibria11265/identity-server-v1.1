using System.Net;
using System.Text.RegularExpressions;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>
/// Submits the panel's forms the way a BROWSER does: take the form's own action attribute from the rendered page and post to it.
/// (Posting to a hand-written URL hid a real bug: the New-user form rendered with an empty action, so Save did nothing.)
/// </summary>
public partial class PanelFormTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Theory]
    [InlineData("/admin/users/edit")]
    [InlineData("/admin/clients/edit")]
    [InlineData("/admin/scopes/edit")]
    [InlineData("/admin/roles")]
    public async Task Every_form_on_a_create_screen_has_an_action_that_names_its_handler(string page)
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var html = await (await browser.GetAsync(page)).Content.ReadAsStringAsync();

        var forms = PostForm().Matches(html).Select(m => m.Value).ToList();
        Assert.NotEmpty(forms);
        foreach (var form in forms.Where(f => !f.Contains("action=\"/Account/Logout\"")))
        {
            var action = Action().Match(form);
            Assert.True(action.Success && action.Groups[1].Value.Contains("handler="), $"{page}: form has no usable action -> {form}");
        }
    }

    [Theory]
    [InlineData("/admin")]
    [InlineData("/admin/users")]
    [InlineData("/admin/users/edit")]
    [InlineData("/admin/clients")]
    [InlineData("/admin/clients/edit")]
    [InlineData("/admin/scopes")]
    [InlineData("/admin/scopes/edit")]
    [InlineData("/admin/roles")]
    [InlineData("/admin/audit")]
    public async Task Every_post_form_in_the_panel_carries_an_antiforgery_token(string page)
    {
        // A hand-written action="..." suppresses the token unless asp-antiforgery is set: the form then fails with 400.
        var user = await factory.CreateUserAsync(roles: ["user"]); // makes the Users list render its per-row forms too
        _ = user;
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var html = await (await browser.GetAsync(page)).Content.ReadAsStringAsync();

        var forms = FormBlock().Matches(html).ToList();
        Assert.NotEmpty(forms); // at least the sign-out form
        foreach (var form in forms)
        {
            Assert.Contains("__RequestVerificationToken", form.Value);
        }
    }

    [Fact]
    public async Task Sign_out_ends_the_session()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var html = await (await browser.GetAsync("/admin")).Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/admin/users")).StatusCode);

        var logoutForm = FormBlock().Matches(html).Select(m => m.Value).First(f => f.Contains("action=\"/Account/Logout\""));
        var token = Token().Match(logoutForm).Groups[1].Value;
        var signOut = await browser.PostAsync("/Account/Logout", new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = token }));
        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);

        var after = await browser.GetAsync("/admin/users");
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode);
        Assert.Contains("/Account/Login", after.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Creating_an_admin_through_the_new_user_form_works_like_in_a_browser()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var email = $"form-admin-{ApiFactory.Unique()}@test.local";
        var mobile = ApiFactory.NewMobile();

        var response = await SubmitAsync(browser, "/admin/users/edit", new()
        {
            ["Input.Name"] = "golam kibria", ["Input.Email"] = email, ["Input.MobileNumber"] = mobile,
            ["Input.Password"] = ApiFactory.StrongPassword, ["Input.TrxLimitPackageId"] = "20", ["Input.TrxFeePackageId"] = "30",
            ["Input.SelectedRoles"] = "admin", ["Input.IsActive"] = "true"
        });

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/admin/users", response.Headers.Location!.OriginalString);

        var created = (await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserQueryService>().GetByMobileAsync(mobile))).Value!;
        Assert.Equal(email, created.Email);
        Assert.Equal([AppRoles.Admin], created.Roles);
        Assert.Equal(20, created.TrxLimitPackageId);
        Assert.Equal(30, created.TrxFeePackageId);
    }

    [Fact]
    public async Task A_rejected_user_form_shows_the_reason_instead_of_silently_doing_nothing()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);

        var response = await SubmitAsync(browser, "/admin/users/edit", new()
        {
            ["Input.Name"] = "Weak Password", ["Input.Email"] = $"weak-{ApiFactory.Unique()}@test.local",
            ["Input.MobileNumber"] = ApiFactory.NewMobile(), ["Input.Password"] = "short", ["Input.IsActive"] = "true"
        });
        var html = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("class=\"alert err\"", html);
    }

    [Fact]
    public async Task Editing_an_existing_user_through_the_form_saves_the_changes()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var page = $"/admin/users/edit/{user.Id}";

        var response = await SubmitAsync(browser, page, new()
        {
            ["Input.Name"] = "Edited In Form", ["Input.Email"] = user.Email, ["Input.MobileNumber"] = user.Mobile,
            ["Input.Status"] = "vip", ["Input.SelectedRoles"] = "user", ["Input.IsActive"] = "true"
        });

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var saved = (await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserQueryService>().GetByIdAsync(user.Id))).Value!;
        Assert.Equal("Edited In Form", saved.Name);
        Assert.Equal("vip", saved.Status);
    }

    [Fact]
    public async Task Registering_an_application_and_creating_a_scope_through_their_forms_work()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);

        var scopeName = "form." + ApiFactory.Unique();
        var scope = await SubmitAsync(browser, "/admin/scopes/edit", new() { ["Input.Name"] = scopeName, ["Input.Resources"] = "form-api" });
        Assert.Equal(HttpStatusCode.Redirect, scope.StatusCode);

        var clientId = "form-client-" + ApiFactory.Unique();
        var client = await SubmitAsync(browser, "/admin/clients/edit", new()
        {
            ["Input.ClientId"] = clientId, ["Input.DisplayName"] = "Form Client", ["Input.ClientType"] = "confidential",
            ["Input.GrantTypes"] = "client_credentials", ["Input.Scopes"] = scopeName
        });
        var html = await client.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, client.StatusCode); // the secret is shown in this response, never redirected
        Assert.Contains("Copy the client secret now", html);
    }

    private async Task<HttpResponseMessage> SubmitAsync(HttpClient browser, string page, Dictionary<string, string> fields)
    {
        var html = await (await browser.GetAsync(page)).Content.ReadAsStringAsync();
        var formTag = PostForm().Matches(html).First(m => m.Value.Contains("class=\"card\""));
        var form = formTag.Value;
        var inner = html[formTag.Index..html.IndexOf("</form>", formTag.Index, StringComparison.Ordinal)];
        var token = Token().Match(inner).Groups[1].Value; // the token of THIS form, as a browser would send it
        Assert.False(string.IsNullOrEmpty(token), $"{page}: the form has no antiforgery token, so the POST would be rejected with 400");
        var action = Action().Match(form);
        Assert.True(action.Success && action.Groups[1].Value.Length > 0, $"{page}: the form has no action, so a browser would post to the bare URL: {form}");

        // resolve exactly like a browser does: relative to the page the form is on
        var target = new Uri(new Uri("http://localhost" + page), System.Net.WebUtility.HtmlDecode(action.Groups[1].Value)).PathAndQuery;
        var body = fields.Append(new("__RequestVerificationToken", token));
        return await browser.PostAsync(target, new FormUrlEncodedContent(body));
    }

    [GeneratedRegex("<form[^>]*method=\"post\"[^>]*>", RegexOptions.IgnoreCase)]
    private static partial Regex PostForm();

    [GeneratedRegex("<form[^>]*method=\"post\"[^>]*>.*?</form>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex FormBlock();

    [GeneratedRegex("action=\"([^\"]*)\"", RegexOptions.IgnoreCase)]
    private static partial Regex Action();

    [GeneratedRegex("name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"")]
    private static partial Regex Token();
}
