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
    IScopeQueryService scopes,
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

        var granted = result.Principal!.GetScopes().ToList();
        var resources = await scopes.ResolveResourcesAsync(granted, HttpContext.RequestAborted);
        // The device gets its own grant: it carries when and how the user authenticated, but not this browser's session id,
        // so signing out of the browser does not silently disconnect the TV / terminal.
        var principal = await principals.CreateAsync(user, granted, resources, UserSession.From(User) with { SessionId = null });
        return SignIn(principal, new AuthenticationProperties { RedirectUri = "/connect/verify?done=true" },
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private async Task DescribeAsync(System.Security.Claims.ClaimsPrincipal devicePrincipal)
    {
        var clientId = devicePrincipal.GetClaim(Claims.ClientId)!;
        var application = await applications.FindByClientIdAsync(clientId, HttpContext.RequestAborted);
        ClientName = application is null ? clientId : await applications.GetDisplayNameAsync(application, HttpContext.RequestAborted) ?? clientId;
        RequestedScopes = devicePrincipal.GetScopes().ToList();
    }

    private IActionResult SignInFirst() =>
        Challenge(new AuthenticationProperties { RedirectUri = Request.PathBase + Request.Path + Request.QueryString },
            IdentityConstants.ApplicationScheme);
}
