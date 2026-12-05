using System.Security.Claims;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Configuration;
using IdentityServer.Infrastructure.Persistence.Entities;
using IdentityServer.Web.OAuth;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;

namespace IdentityServer.Web.Pages.Account;

/// <summary>
/// The "password accepted, second factor still required" step. It lives in Identity's short-lived two-factor cookie, which
/// carries only the user id and grants no access: the real session cookie is issued only after the code is verified.
/// </summary>
internal static class PendingMfa
{
    public const string ChallengePage = "/Account/LoginWith2fa";
    public const string EnrollPage = "/Account/EnrollAuthenticator";

    /// <summary>Administrators always (Security:RequireAdminMfa); anyone else who turned two-factor on.</summary>
    public static async Task<bool> IsRequiredAsync(UserManager<AspNetUser> users, AspNetUser user, SecurityOptions security) =>
        await users.GetTwoFactorEnabledAsync(user)
        || (security.RequireAdminMfa && (await users.GetRolesAsync(user)).Any(r => r is AppRoles.SuperAdmin or AppRoles.Admin));

    public static async Task<bool> IsEnrolledAsync(UserManager<AspNetUser> users, AspNetUser user) =>
        await users.GetTwoFactorEnabledAsync(user) && !string.IsNullOrEmpty(await users.GetAuthenticatorKeyAsync(user));

    public static Task BeginAsync(HttpContext http, AspNetUser user) =>
        http.SignInAsync(IdentityConstants.TwoFactorUserIdScheme, new ClaimsPrincipal(
            new ClaimsIdentity([new Claim(ClaimTypes.Name, user.Id.ToString())], IdentityConstants.TwoFactorUserIdScheme)));

    public static async Task<AspNetUser?> UserAsync(HttpContext http, UserManager<AspNetUser> users)
    {
        var result = await http.AuthenticateAsync(IdentityConstants.TwoFactorUserIdScheme);
        var id = result.Succeeded ? result.Principal?.FindFirst(ClaimTypes.Name)?.Value : null;
        var user = id is null ? null : await users.FindByIdAsync(id);
        return user is { IsActive: true } ? user : null;
    }

    /// <summary>Second factor verified: drop the pending state and start the real session, recording how the user authenticated.</summary>
    public static async Task CompleteAsync(HttpContext http, SignInManager<AspNetUser> signIn, UserManager<AspNetUser> users,
        IAuditWriter audit, TimeProvider clock, AspNetUser user, params string[] methods)
    {
        await http.SignOutAsync(IdentityConstants.TwoFactorUserIdScheme);
        await signIn.SignInWithClaimsAsync(user, isPersistent: false, UserSession.Start(clock.GetUtcNow(), methods).ToClaims());
        user.LastLoginAtUtc = clock.GetUtcNow().UtcDateTime;
        await users.UpdateAsync(user);
        await audit.WriteAsync("auth.login.success", true, user.Id.ToString(), "mfa=" + string.Join('+', methods), actorOverride: user.Id.ToString());
    }

    public static string NextUrl(string next, string? returnUrl, Microsoft.AspNetCore.Mvc.IUrlHelper url) =>
        next + "?returnUrl=" + Uri.EscapeDataString(url.IsLocalUrl(returnUrl) ? returnUrl! : "/admin");
}
