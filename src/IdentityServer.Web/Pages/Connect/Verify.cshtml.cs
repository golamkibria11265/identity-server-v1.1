using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence.Entities;
using IdentityServer.Web.OAuth;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Web.Pages.Connect;

/// <summary>
/// RFC 8628 §3.3 verification URI. The user, signed in on any browser, enters the code shown on the device (TV, POS terminal,
/// CLI), sees which application asks for which permissions, and approves or denies. The device then receives its tokens.
/// </summary>
[EnableRateLimiting(AppPolicies.AuthRateLimit)]
public sealed class VerifyModel(
    IOpenIddictApplicationManager applications,
    IClientAccessPolicy clients,
    IUserPrincipalFactory principals,
    IRolePermissionService rolePermissions,
    UserManager<AspNetUser> userManager) : PageModel
{
    public string? UserCode { get; private set; }
    public string? ClientName { get; private set; }
    public IReadOnlyList<string> RequestedScopes { get; private set; } = [];
    public string? Error { get; private set; }
    public bool Approved { get; private set; }
    public bool Denied { get; private set; }

    public async Task<IActionResult> OnGetAsync(bool done = false, bool denied = false)
    {
        if (User.Identity?.IsAuthenticated != true)
        {
            return SignInFirst();
        }

        Approved = done;
        Denied = denied;
        UserCode = HttpContext.GetOpenIddictServerRequest()?.UserCode;
        if (string.IsNullOrEmpty(UserCode))
        {
            return Page(); // code entry form
        }

        var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (!result.Succeeded || string.IsNullOrEmpty(result.Principal?.GetClaim(Claims.ClientId)))
        {
            Error = "This code is not valid or has expired. Check the code shown on your device.";
            return Page();
        }

        await DescribeAsync(result.Principal);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string? decision)
    {
        if (User.Identity?.IsAuthenticated != true)
        {
            return SignInFirst();
        }

        var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var clientId = result.Principal?.GetClaim(Claims.ClientId);
        if (!result.Succeeded || string.IsNullOrEmpty(clientId))
        {
            Error = "This code is not valid or has expired. Check the code shown on your device.";
            return Page();
        }

        if (decision != "approve")
        {
            return Forbid(new AuthenticationProperties { RedirectUri = "/connect/verify?denied=true" },
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        var user = await userManager.GetUserAsync(User);
        if (user is null || !user.IsActive || !await clients.IsEnabledAsync(clientId, HttpContext.RequestAborted))
        {
            return Forbid(new AuthenticationProperties { RedirectUri = "/connect/verify?denied=true" },
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        // Same rule as the browser sign-in (RFC 6749 §3.3): the device gets what the user's roles allow, and when nothing the
        // device asked for can be granted the request is denied instead of issuing tokens that carry nothing.
        var requested = result.Principal!.GetScopes().ToList();
        if (requested.Count > 0 && (await GrantableAsync(user, requested)).Count == 0)
        {
            return Forbid(new AuthenticationProperties { RedirectUri = "/connect/verify?denied=true" },
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        // The device gets its own grant: it carries when and how the user authenticated, but not this browser's session id,
        // so signing out of the browser does not silently disconnect the TV / terminal.
        var principal = await principals.CreateAsync(user, requested, UserSession.From(User) with { SessionId = null });
        return SignIn(principal, new AuthenticationProperties { RedirectUri = "/connect/verify?done=true" },
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private async Task DescribeAsync(System.Security.Claims.ClaimsPrincipal devicePrincipal)
    {
        var clientId = devicePrincipal.GetClaim(Claims.ClientId)!;
        var application = await applications.FindByClientIdAsync(clientId, HttpContext.RequestAborted);
        ClientName = application is null ? clientId : await applications.GetDisplayNameAsync(application, HttpContext.RequestAborted) ?? clientId;
        // Show what approving would really give this user: their roles may allow fewer scopes than the device asked for.
        var requested = devicePrincipal.GetScopes().ToList();
        var user = await userManager.GetUserAsync(User);
        RequestedScopes = user is null ? requested : await GrantableAsync(user, requested);
    }

    private async Task<IReadOnlyList<string>> GrantableAsync(AspNetUser user, IReadOnlyList<string> requested)
    {
        var roles = (await userManager.GetRolesAsync(user)).ToList();
        var allowed = await rolePermissions.AllowedScopesAsync(roles, HttpContext.RequestAborted);
        return ScopeEntitlements.EffectiveUserScopes(requested, roles, allowed);
    }

    private IActionResult SignInFirst() =>
        Challenge(new AuthenticationProperties { RedirectUri = Request.PathBase + Request.Path + Request.QueryString },
            IdentityConstants.ApplicationScheme);
}
