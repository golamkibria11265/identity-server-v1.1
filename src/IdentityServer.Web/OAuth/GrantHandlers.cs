using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Web.OAuth;

public sealed record TokenGrantContext(OpenIddictRequest Request, HttpContext HttpContext, CancellationToken CancellationToken);

/// <summary>
/// Strategy per OAuth grant type (Open/Closed): adding a grant means adding a class, not editing a switch.
/// </summary>
public interface ITokenGrantHandler
{
    bool CanHandle(OpenIddictRequest request);
    Task<IActionResult> HandleAsync(TokenGrantContext context);
}

internal static class OAuthResults
{
    public static IActionResult Forbid(string error, string description) =>
        new ForbidResult(
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description
            }));

    public static IActionResult SignIn(System.Security.Claims.ClaimsPrincipal principal) =>
        new Microsoft.AspNetCore.Mvc.SignInResult(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme, principal);
}

internal sealed class ClientCredentialsGrantHandler(
    IOpenIddictApplicationManager applications,
    IClientPrincipalFactory principals,
    IScopeQueryService scopes,
    IAuditWriter audit) : ITokenGrantHandler
{
    public bool CanHandle(OpenIddictRequest request) => request.IsClientCredentialsGrantType();

    public async Task<IActionResult> HandleAsync(TokenGrantContext context)
    {
        var request = context.Request;
        var application = await applications.FindByClientIdAsync(request.ClientId ?? string.Empty, context.CancellationToken);
        if (application is null)
        {
            return OAuthResults.Forbid(Errors.InvalidClient, "The client application is not valid.");
        }

        // Only the scopes explicitly requested (and already validated against the client's permissions) are granted.
        var granted = request.GetScopes().ToList();
        var resources = await scopes.ResolveResourcesAsync(granted, context.CancellationToken);
        if (!ResourceIndicators.AreAllowed(request, resources))
        {
            return OAuthResults.Forbid(Errors.InvalidTarget, ResourceIndicators.Description);
        }
        var displayName = await applications.GetDisplayNameAsync(application, context.CancellationToken) ?? request.ClientId!;

        await audit.WriteAsync("auth.client_credentials.success", true, request.ClientId, $"scopes=[{string.Join(' ', granted)}]", actorOverride: request.ClientId, ct: context.CancellationToken);
        return OAuthResults.SignIn(principals.Create(request.ClientId!, displayName, granted, resources));
    }
}

/// <summary>Redeems authorization codes, device codes and refresh tokens, re-validating the user on every redemption.</summary>
internal sealed class CodeAndRefreshGrantHandler(
    UserManager<AspNetUser> userManager,
    IUserPrincipalFactory principals,
    IAuditWriter audit) : ITokenGrantHandler
{
    // The device code (RFC 8628) is redeemed exactly like an authorization code: the principal was approved on /connect/verify.
    public bool CanHandle(OpenIddictRequest request) =>
        request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType() || request.IsDeviceCodeGrantType();

    public async Task<IActionResult> HandleAsync(TokenGrantContext context)
    {
        var authentication = await context.HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var original = authentication.Principal;
        var subject = original?.GetClaim(Claims.Subject);
        if (original is null || !long.TryParse(subject, out _))
        {
            return OAuthResults.Forbid(Errors.InvalidGrant, "The token is no longer valid.");
        }

        var user = await userManager.FindByIdAsync(subject!);
        if (user is null || !user.IsActive)
        {
            return OAuthResults.Forbid(Errors.InvalidGrant, "The user is no longer allowed to sign in.");
        }
        if (await userManager.IsLockedOutAsync(user))
        {
            return OAuthResults.Forbid(Errors.InvalidGrant, "The account is temporarily locked.");
        }

        // A password reset / role change / deactivation rotates the stamp and invalidates outstanding refresh tokens.
        var stamp = original.GetClaim(UserPrincipalFactory.SecurityStampClaim);
        if (userManager.SupportsUserSecurityStamp && stamp != await userManager.GetSecurityStampAsync(user))
        {
            await audit.WriteAsync("auth.refresh.rejected", false, subject, "security stamp changed", ct: context.CancellationToken);
            return OAuthResults.Forbid(Errors.InvalidGrant, "The user credentials have changed. Please sign in again.");
        }

        // auth_time, sid and amr describe the original sign-in, not this redemption: carry them over.
        // Scopes are re-evaluated here: a role permission removed since the last token is dropped from the new one.
        var principal = await principals.CreateAsync(user, original.GetScopes(), UserSession.From(original));
        return OAuthResults.SignIn(principal);
    }
}
