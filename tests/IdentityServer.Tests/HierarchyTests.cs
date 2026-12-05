using System.Net;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using IdentityServer.Infrastructure.Persistence.Entities;

namespace IdentityServer.Tests;

/// <summary>
/// superadmin: exactly one, seeded, does everything and creates admins and users.
/// admin:      created by the super admin, manages ordinary users only.
/// user:       no management access at all.
/// </summary>
public class HierarchyTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private Task<HttpResponseMessage> Send(HttpMethod method, string url, string token, object? body = null) =>
        _client.SendAsync(TestHelpers.Json(method, url, body, token));

    private static object NewUserBody(string role) => new
    {
        name = "Created " + role, email = $"{role}-{ApiFactory.Unique()}@test.local",
        mobileNumber = ApiFactory.NewMobile(), password = ApiFactory.StrongPassword, roles = new[] { role }
    };

    // ---------- the single super administrator ----------

    [Fact]
    public async Task There_is_exactly_one_super_administrator()
    {
        var count = await factory.WithServiceAsync(async sp =>
            (await sp.GetRequiredService<UserManager<AspNetUser>>().GetUsersInRoleAsync(AppRoles.SuperAdmin)).Count);
        Assert.Equal(1, count);
    }

    [Fact]
    public async Task Nobody_can_create_a_second_super_administrator()
    {
        // 1) as the system (services called directly)
        var viaService = await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserCommandService>().CreateAsync(new CreateUserRequest
        {
            Name = "Second Super", Email = $"s2-{ApiFactory.Unique()}@test.local", MobileNumber = ApiFactory.NewMobile(),
            Password = ApiFactory.StrongPassword, Roles = [AppRoles.SuperAdmin]
        }));
        Assert.Equal(ErrorKind.Forbidden, viaService.Error?.Kind);

        // 2) as the real super administrator over the API
        var token = await factory.LoginSuperAdminAsync();
        var viaApi = await Send(HttpMethod.Post, "/api/v1/users", token, NewUserBody("superadmin"));
        Assert.Equal(HttpStatusCode.Forbidden, viaApi.StatusCode);

        // 3) promoting an existing account is refused too
        var ordinary = await factory.CreateUserAsync(roles: ["user"]);
        var promote = await Send(HttpMethod.Put, $"/api/v1/users/{ordinary.Id}/roles", token, new { roles = new[] { "superadmin" } });
        Assert.Equal(HttpStatusCode.Forbidden, promote.StatusCode);
    }

    [Fact]
    public async Task The_super_administrator_cannot_be_deactivated_demoted_or_deleted()
    {
        var token = await factory.LoginSuperAdminAsync();
        var self = (await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserQueryService>().GetByMobileAsync(ApiFactory.SuperAdminMobile))).Value!;

        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Put, $"/api/v1/users/{self.Id}/status", token, new { isActive = false })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Put, $"/api/v1/users/{self.Id}/roles", token, new { roles = Array.Empty<string>() })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Delete, $"/api/v1/users/{self.Id}", token)).StatusCode);

        // even the system/trusted automation may not touch the super administrator
        var asSystem = await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserCommandService>().SetActiveAsync(self.Id, false));
        Assert.False(asSystem.Succeeded);
    }

    [Fact]
    public async Task The_super_administrator_role_cannot_be_deleted_or_recreated()
    {
        var token = await factory.LoginSuperAdminAsync();
        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Delete, "/api/v1/roles/superadmin", token)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await Send(HttpMethod.Post, "/api/v1/roles", token, new { name = "superadmin" })).StatusCode);
    }

    // ---------- what the super administrator can do ----------

    [Fact]
    public async Task Super_administrator_creates_admins_and_users_and_reaches_every_management_area()
    {
        var token = await factory.LoginSuperAdminAsync();

        Assert.Equal(HttpStatusCode.Created, (await Send(HttpMethod.Post, "/api/v1/users", token, NewUserBody("admin"))).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await Send(HttpMethod.Post, "/api/v1/users", token, NewUserBody("user"))).StatusCode);

        foreach (var area in new[] { "users", "clients", "scopes", "roles", "audit-logs" })
        {
            Assert.Equal(HttpStatusCode.OK, (await Send(HttpMethod.Get, $"/api/v1/{area}", token)).StatusCode);
        }
    }

    [Fact]
    public async Task Super_administrator_can_promote_a_user_to_admin()
    {
        var token = await factory.LoginSuperAdminAsync();
        var user = await factory.CreateUserAsync(roles: ["user"]);

        var promote = await Send(HttpMethod.Put, $"/api/v1/users/{user.Id}/roles", token, new { roles = new[] { "admin" } });
        Assert.Equal(HttpStatusCode.OK, promote.StatusCode);
    }

    // ---------- what an admin can and cannot do ----------

    [Fact]
    public async Task Admin_manages_ordinary_users()
    {
        var admin = await factory.SignedInAsync(AppRoles.Admin);
        var target = await factory.CreateUserAsync(roles: ["user"]);

        Assert.Equal(HttpStatusCode.Created, (await Send(HttpMethod.Post, "/api/v1/users", admin.Token, NewUserBody("user"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send(HttpMethod.Put, $"/api/v1/users/{target.Id}", admin.Token, new { name = "Renamed By Admin" })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await Send(HttpMethod.Put, $"/api/v1/users/{target.Id}/status", admin.Token, new { isActive = false })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await Send(HttpMethod.Post, $"/api/v1/users/{target.Id}/unlock", admin.Token)).StatusCode);
    }

    [Fact]
    public async Task Admin_cannot_create_or_promote_admins_or_a_super_admin()
    {
        var admin = await factory.SignedInAsync(AppRoles.Admin);
        var ordinary = await factory.CreateUserAsync(roles: ["user"]);

        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Post, "/api/v1/users", admin.Token, NewUserBody("admin"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Post, "/api/v1/users", admin.Token, NewUserBody("superadmin"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Put, $"/api/v1/users/{ordinary.Id}/roles", admin.Token, new { roles = new[] { "admin" } })).StatusCode);
    }

    [Fact]
    public async Task Admin_cannot_see_or_touch_other_admins_or_the_super_administrator()
    {
        var admin = await factory.SignedInAsync(AppRoles.Admin);
        var otherAdmin = await factory.CreateUserAsync(roles: ["admin"]);
        var superAdmin = (await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserQueryService>().GetByMobileAsync(ApiFactory.SuperAdminMobile))).Value!;

        // invisible: not found, so their existence is not even confirmed
        Assert.Equal(HttpStatusCode.NotFound, (await Send(HttpMethod.Get, $"/api/v1/users/{superAdmin.Id}", admin.Token)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(HttpMethod.Get, $"/api/v1/users/{otherAdmin.Id}", admin.Token)).StatusCode);
        var list = await (await Send(HttpMethod.Get, "/api/v1/users?pageSize=100", admin.Token)).Content.ReadAsStringAsync();
        Assert.DoesNotContain(ApiFactory.SuperAdminEmail, list);
        Assert.DoesNotContain(otherAdmin.Email, list);

        // and untouchable even if the id is guessed
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Put, $"/api/v1/users/{otherAdmin.Id}/status", admin.Token, new { isActive = false })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Delete, $"/api/v1/users/{otherAdmin.Id}", admin.Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Post, $"/api/v1/users/{superAdmin.Id}/password", admin.Token, new { newPassword = "Hijack-Passw0rd!77" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Put, $"/api/v1/users/{superAdmin.Id}", admin.Token, new { email = "takeover@test.local" })).StatusCode);
    }

    [Theory]
    [InlineData("clients")]
    [InlineData("scopes")]
    [InlineData("roles")]
    [InlineData("audit-logs")]
    public async Task Admin_cannot_use_platform_management_areas(string area)
    {
        var admin = await factory.SignedInAsync(AppRoles.Admin);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Get, $"/api/v1/{area}", admin.Token)).StatusCode);
    }

    [Fact]
    public async Task Ordinary_user_has_no_management_access()
    {
        var user = await factory.SignedInAsync(AppRoles.User);
        foreach (var area in new[] { "users", "clients", "scopes", "roles", "audit-logs" })
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Get, $"/api/v1/{area}", user.Token)).StatusCode);
        }
        Assert.Equal(HttpStatusCode.OK, (await Send(HttpMethod.Get, "/api/v1/me", user.Token)).StatusCode); // own profile still works
    }

    [Fact]
    public async Task Role_pickers_never_offer_superadmin_and_offer_admin_only_to_full_access()
    {
        var offered = (await factory.WithServiceAsync(sp => sp.GetRequiredService<IRoleAssignmentPolicy>().AssignableRolesAsync())).Select(r => r.Name).ToList();
        Assert.DoesNotContain(AppRoles.SuperAdmin, offered);
        Assert.Contains(AppRoles.Admin, offered);   // no HTTP request = the system itself = full access
        Assert.Contains(AppRoles.User, offered);
    }

    // ---------- the admin panel enforces the same hierarchy ----------

    [Fact]
    public async Task Admin_panel_super_admin_sees_everything_admin_sees_users_only_user_sees_nothing()
    {
        var superAdmin = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        foreach (var page in new[] { "/admin", "/admin/users", "/admin/clients", "/admin/scopes", "/admin/roles", "/admin/audit" })
        {
            Assert.Equal(HttpStatusCode.OK, (await superAdmin.GetAsync(page)).StatusCode);
        }

        var adminUser = await factory.CreateUserAsync(roles: ["admin"]);
        var admin = await factory.BrowserLoginAsync(adminUser.Email, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/admin")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/admin/users")).StatusCode);
        foreach (var page in new[] { "/admin/clients", "/admin/scopes", "/admin/roles", "/admin/audit" })
        {
            var response = await admin.GetAsync(page);
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.Contains("/Account/AccessDenied", response.Headers.Location!.OriginalString);
        }

        var ordinary = await factory.CreateUserAsync(roles: ["user"]);
        var user = await factory.BrowserLoginAsync(ordinary.Email, ApiFactory.StrongPassword);
        foreach (var page in new[] { "/admin", "/admin/users", "/admin/clients" })
        {
            var response = await user.GetAsync(page);
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.Contains("/Account/AccessDenied", response.Headers.Location!.OriginalString);
        }
    }

    [Fact]
    public async Task Admin_panel_hides_privileged_accounts_from_admins_and_navigation_matches_the_role()
    {
        var adminUser = await factory.CreateUserAsync(roles: ["admin"]);
        var admin = await factory.BrowserLoginAsync(adminUser.Email, ApiFactory.StrongPassword);
        // Razor HTML-encodes '+' (as &#x2B;), so compare against the encoded form or the check would pass vacuously.
        var encodedMobile = System.Text.Encodings.Web.HtmlEncoder.Default.Encode(ApiFactory.SuperAdminMobile);
        Assert.NotEqual(ApiFactory.SuperAdminMobile, encodedMobile);

        var html = await (await admin.GetAsync("/admin/users")).Content.ReadAsStringAsync();
        Assert.Contains("Test User", html);                       // the page does list ordinary users...
        Assert.DoesNotContain(encodedMobile, html);               // ...but not the super administrator
        Assert.DoesNotContain("/admin/clients", html);            // no platform links for admins

        var superAdmin = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var superHtml = await (await superAdmin.GetAsync("/admin/users")).Content.ReadAsStringAsync();
        Assert.Contains(encodedMobile, superHtml);
        Assert.Contains("protected account", superHtml); // no Deactivate/Delete buttons on the super admin row
        Assert.Contains("/admin/clients", superHtml);
    }
}
