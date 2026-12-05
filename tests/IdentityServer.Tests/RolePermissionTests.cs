using System.Net;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Identity;

namespace IdentityServer.Tests;

public class RolePermissionRulesTests
{
    private static readonly IReadOnlySet<string> Known = new HashSet<string> { "orders.read", "orders.refund", AppScopes.IdentityManage };

    [Fact]
    public void Ordinary_api_scopes_are_accepted_for_a_custom_role() =>
        Assert.Null(RolePermissionRules.Validate("support", ["orders.read", "orders.refund"], Known));

    [Fact]
    public void An_empty_set_is_valid_and_switches_everything_off() =>
        Assert.Null(RolePermissionRules.Validate("support", [], Known));

    [Fact]
    public void The_super_administrator_cannot_be_limited() =>
        Assert.Equal(ErrorKind.Forbidden, RolePermissionRules.Validate(AppRoles.SuperAdmin, ["orders.read"], Known)!.Kind);

    [Theory]
    [InlineData("openid")]
    [InlineData("Profile")]
    [InlineData("offline_access")]
    public void Standard_openid_scopes_are_not_role_controlled(string scope) =>
        Assert.NotNull(RolePermissionRules.Validate("support", [scope], Known));

    [Fact]
    public void Unknown_scopes_are_rejected() =>
        Assert.NotNull(RolePermissionRules.Validate("support", ["does.not.exist"], Known));

    [Fact]
    public void Scope_names_are_case_sensitive() =>
        Assert.NotNull(RolePermissionRules.Validate("support", ["Orders.Read"], Known));

    [Fact]
    public void The_management_scope_is_never_role_controlled()
    {
        Assert.NotNull(RolePermissionRules.Validate("support", [AppScopes.IdentityManage], Known));
        Assert.NotNull(RolePermissionRules.Validate(AppRoles.User, [AppScopes.IdentityManage], Known));
        // Administrators carry it by their own rule, not through a role row.
        Assert.NotNull(RolePermissionRules.Validate(AppRoles.Admin, [AppScopes.IdentityManage], Known));
    }

    [Fact]
    public void Clean_trims_deduplicates_and_sorts() =>
        Assert.Equal(["a", "b"], RolePermissionRules.Clean([" b ", "a", "b", ""]));

    [Fact]
    public void Too_many_scopes_are_rejected() =>
        Assert.NotNull(RolePermissionRules.Validate("support",
            Enumerable.Range(0, RolePermissionRules.MaxScopesPerRole + 1).Select(i => "s" + i).ToList(), Known));
}

public class RolePermissionApiTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private Task<HttpResponseMessage> Send(HttpMethod method, string url, string token, object? body = null) =>
        _client.SendAsync(TestHelpers.Json(method, url, body, token));

    private async Task<(string Token, string Role, string Read, string Refund)> ArrangeAsync()
    {
        var token = await factory.LoginSuperAdminAsync();
        var suffix = ApiFactory.Unique();
        var role = "support-" + suffix;
        var read = $"orders{suffix}.read";
        var refund = $"orders{suffix}.refund";
        Assert.Equal(HttpStatusCode.Created, (await Send(HttpMethod.Post, "/api/v1/roles", token, new { name = role })).StatusCode);
        foreach (var scope in new[] { read, refund })
        {
            Assert.Equal(HttpStatusCode.Created, (await Send(HttpMethod.Post, "/api/v1/scopes", token, new { name = scope, resources = new[] { "orders-api" } })).StatusCode);
        }
        return (token, role, read, refund);
    }

    private static string[] Scopes(System.Text.Json.JsonElement json) =>
        json.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()!).ToArray();

    [Fact]
    public async Task A_new_role_has_no_permissions_and_they_can_be_replaced()
    {
        var (token, role, read, refund) = await ArrangeAsync();

        var initial = await Send(HttpMethod.Get, $"/api/v1/roles/{role}/permissions", token);
        Assert.Equal(HttpStatusCode.OK, initial.StatusCode);
        Assert.Empty(Scopes(await initial.ReadJsonAsync()));

        var both = await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = new[] { refund, read } });
        Assert.Equal(HttpStatusCode.OK, both.StatusCode);
        Assert.Equal([read, refund], Scopes(await both.ReadJsonAsync()).Order().ToArray());

        var one = await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = new[] { read } });
        Assert.Equal([read], Scopes(await one.ReadJsonAsync()));
        Assert.Equal([read], Scopes(await (await Send(HttpMethod.Get, $"/api/v1/roles/{role}/permissions", token)).ReadJsonAsync()));

        var none = await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = Array.Empty<string>() });
        Assert.Empty(Scopes(await none.ReadJsonAsync()));
    }

    [Fact]
    public async Task Invalid_requests_are_rejected_and_change_nothing()
    {
        var (token, role, read, _) = await ArrangeAsync();
        await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = new[] { read } });

        Assert.Equal(HttpStatusCode.BadRequest, (await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = new[] { "nope" } })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = new[] { "openid" } })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = new[] { AppScopes.IdentityManage } })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(HttpMethod.Put, "/api/v1/roles/no-such-role/permissions", token, new { scopes = new[] { read } })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(HttpMethod.Get, "/api/v1/roles/no-such-role/permissions", token)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Put, $"/api/v1/roles/{AppRoles.SuperAdmin}/permissions", token, new { scopes = new[] { read } })).StatusCode);

        // The earlier valid grant is untouched by the rejected requests.
        Assert.Equal([read], Scopes(await (await Send(HttpMethod.Get, $"/api/v1/roles/{role}/permissions", token)).ReadJsonAsync()));
    }

    [Fact]
    public async Task Changes_are_audited_and_unchanged_saves_are_not()
    {
        var (token, role, read, refund) = await ArrangeAsync();
        await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = new[] { read } });
        await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = new[] { read } }); // no change
        await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", token, new { scopes = new[] { refund } });

        var logs = await (await Send(HttpMethod.Get, "/api/v1/audit-logs?action=role.permissions.update&pageSize=200", token)).ReadJsonAsync();
        var mine = logs.GetProperty("items").EnumerateArray().Where(l => l.GetProperty("target").GetString() == role).ToList();
        Assert.Equal(2, mine.Count);
        var details = string.Join(" | ", mine.Select(l => l.GetProperty("details").GetString()));
        Assert.Contains($"added: [{read}]", details);
        Assert.Contains($"added: [{refund}]; removed: [{read}]", details);
    }

    [Fact]
    public async Task Ordinary_users_cannot_read_or_change_role_permissions()
    {
        var (_, role, read, _) = await ArrangeAsync();
        var user = await factory.SignedInAsync(AppRoles.User);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Get, $"/api/v1/roles/{role}/permissions", user.Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Put, $"/api/v1/roles/{role}/permissions", user.Token, new { scopes = new[] { read } })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(new HttpRequestMessage(HttpMethod.Get, $"/api/v1/roles/{role}/permissions"))).StatusCode);
    }
}

/// <summary>The admin panel page: it must post to its own handler, carry the antiforgery token, and save what is ticked.</summary>
public class RolePermissionPanelTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Fact]
    public async Task Ticking_a_scope_in_the_panel_saves_it_for_the_role()
    {
        var suffix = ApiFactory.Unique();
        var role = "panel-" + suffix;
        var scope = $"panel{suffix}.read";
        var api = factory.CreateClient();
        var token = await factory.LoginSuperAdminAsync();
        Assert.Equal(HttpStatusCode.Created, (await api.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/roles", new { name = role }, token))).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await api.SendAsync(TestHelpers.Json(HttpMethod.Post, "/api/v1/scopes", new { name = scope, resources = new[] { "panel-api" } }, token))).StatusCode);

        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var page = $"/admin/roles/permissions/{role}";
        var html = await (await browser.GetAsync(page)).Content.ReadAsStringAsync();
        Assert.Contains(scope, html);
        Assert.DoesNotContain("checked", html.Split("name=\"scopesSelected\"", 2)[1].Split('>', 2)[0]);

        var form = System.Text.RegularExpressions.Regex.Match(html, "<form[^>]*method=\"post\"[^>]*action=\"([^\"]*handler=Save[^\"]*)\"|<form[^>]*action=\"([^\"]*handler=Save[^\"]*)\"[^>]*method=\"post\"");
        Assert.True(form.Success, "the permissions form must post to its Save handler");
        var action = System.Net.WebUtility.HtmlDecode(form.Groups[1].Success ? form.Groups[1].Value : form.Groups[2].Value);

        var saved = await browser.PostAsync(action, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = AuthHelpers.AntiforgeryToken().Match(html).Groups[1].Value,
            ["scopesSelected"] = scope
        }));
        Assert.Equal(HttpStatusCode.Redirect, saved.StatusCode);

        var current = await (await api.SendAsync(TestHelpers.Json(HttpMethod.Get, $"/api/v1/roles/{role}/permissions", null, token))).ReadJsonAsync();
        Assert.Equal([scope], current.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()!).ToArray());

        var again = await (await browser.GetAsync(page)).Content.ReadAsStringAsync();
        Assert.Contains("checked", again.Split("name=\"scopesSelected\"", 2)[1].Split('>', 2)[0]);
    }

    [Fact]
    public async Task The_super_administrator_has_no_permissions_page_link_and_ordinary_roles_do()
    {
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var html = await (await browser.GetAsync("/admin/roles")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("/admin/roles/permissions/superadmin", html);
        Assert.Contains("/admin/roles/permissions/user", html);
    }
}
