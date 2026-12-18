using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence.Entities;
using IdentityServer.Web.OAuth;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Primitives;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Web.Controllers.Connect;

/// <summary>
/// OpenID Connect / OAuth 2.0 protocol endpoints. Contains protocol plumbing only:
/// grant logic lives in <see cref="ITokenGrantHandler"/> strategies, claims in principal factories.
/// </summary>
[ApiController]
[ApiExplorerSettings(IgnoreApi = true)]
[EnableRateLimiting(AppPolicies.AuthRateLimit)]
public sealed class ConnectController(
    IEnumerable<ITokenGrantHandler> grantHandlers,
    IClientAccessPolicy clientPolicy,
    IUserPrincipalFactory principals,
    UserManager<AspNetUser> userManager,
    SignInManager<AspNetUser> signInManager,
    IBackchannelLogout backchannelLogout,
    IConsentStore consent,
    IScopeQueryService scopeQueries,
    ConsentTickets consentTickets,
    IAuditWriter audit,
    TimeProvider clock) : ControllerBase
{
    [HttpPost("~/" + ProtocolEndpoints.Token), IgnoreAntiforgeryToken, Produces("application/json")]
    public async Task<IActionResult> Token(CancellationToken ct)
    {
        var request = GetRequest();

        if (!string.IsNullOrEmpty(request.ClientId) && !await clientPolicy.IsEnabledAsync(request.ClientId, ct))
        {
            return OAuthResults.Forbid(Errors.InvalidClient, "The client application is disabled.");
        }

        var handler = grantHandlers.FirstOrDefault(h => h.CanHandle(request));
        return handler is null
            ? OAuthResults.Forbid(Errors.UnsupportedGrantType, "The specified grant type is not supported.")
            : await handler.HandleAsync(new TokenGrantContext(request, HttpContext, ct));
    }

    [HttpGet("~/" + ProtocolEndpoints.Authorize), HttpPost("~/" + ProtocolEndpoints.Authorize), IgnoreAntiforgeryToken]
    public async Task<IActionResult> Authorize(CancellationToken ct)
    {
        var request = GetRequest();

        if (!await clientPolicy.IsEnabledAsync(request.ClientId ?? string.Empty, ct))
        {
            return OAuthResults.Forbid(Errors.AccessDenied, "The client application is disabled.");
        }

        // Single sign-on: the Identity cookie is the SSO session shared by all client applications.
        var authentication = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        var session = UserSession.From(authentication.Principal);
        var needsLogin = !authentication.Succeeded
                         || request.HasPromptValue(PromptValues.Login)
                         || IsOlderThanMaxAge(request, session.AuthenticatedAt);

        if (needsLogin)
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return OAuthResults.Forbid(Errors.LoginRequired, "The user is not logged in.");
            }

            // Strip prompt=login before bouncing so the user is not sent to the login page forever.
            return Challenge(
                authenticationSchemes: [IdentityConstants.ApplicationScheme],
                properties: new AuthenticationProperties { RedirectUri = AuthorizeUrlWithout(request, PromptValues.Login) });
        }

        var user = await userManager.GetUserAsync(authentication.Principal!);
        if (user is null || !user.IsActive)
        {
            await signInManager.SignOutAsync();
            return OAuthResults.Forbid(Errors.AccessDenied, "The user is no longer allowed to sign in.");
        }

        var requested = request.GetScopes().ToList();
        var principal = await principals.CreateAsync(user, requested, session);

        // RFC 6749 §3.3: granting fewer scopes than requested is allowed (the token response lists what was granted), but a request
        // where nothing can be granted fails with invalid_scope instead of issuing a token that carries nothing.
        var granted = principal.GetScopes().ToList();
        if (!ResourceIndicators.AreAllowed(request, await scopeQueries.ResolveResourcesAsync(granted, ct)))
        {
            return OAuthResults.Forbid(Errors.InvalidTarget, ResourceIndicators.Description);
        }
        if (granted.Count < requested.Count)
        {
            var dropped = string.Join(' ', requested.Except(granted));
            if (granted.Count == 0)
            {
                await audit.WriteAsync("auth.scope.denied", false, request.ClientId, $"user={user.Id}; dropped=[{dropped}]", ct: ct);
                return OAuthResults.Forbid(Errors.InvalidScope, "None of the requested scopes is allowed for this user.");
            }
            await audit.WriteAsync("auth.scope.narrowed", true, request.ClientId,
                $"user={user.Id}; granted=[{string.Join(' ', granted)}]; dropped=[{dropped}]", ct: ct);
        }

        // Third-party applications: the user must approve what the application receives, once. prompt=consent asks again.
        // The consent page returns here (with prompt=consent removed, or it would ask forever).
        if (await consent.IsRequiredAsync(request.ClientId!, ct)
            && (request.HasPromptValue(PromptValues.Consent) || !await consent.HasConsentAsync(request.ClientId!, user.Id.ToString(), granted, ct)))
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return OAuthResults.Forbid(Errors.ConsentRequired, "The user has not approved this application.");
            }
            var ticket = consentTickets.Protect(new ConsentTicketData(
                request.ClientId!, user.Id.ToString(), granted, request.RedirectUri, request.State, AuthorizeUrlWithout(request, PromptValues.Consent)));
            return Redirect("/connect/consent?ticket=" + Uri.EscapeDataString(ticket));
        }

        // Remember that this browser session (sid) signed in to this application, so signing out can notify it (back-channel
        // logout) and revoke exactly this session's tokens. Codes and refresh tokens are linked to this authorization.
        if (session.SessionId is { } sid)
        {
            principal.SetAuthorizationId(await backchannelLogout.TrackAsync(principal, request.ClientId!, user.Id.ToString(), sid, ct));
        }
        return OAuthResults.SignIn(principal);
    }

    /// <summary>
    /// OIDC RP-Initiated Logout. OpenIddict has already validated id_token_hint / post_logout_redirect_uri against the
    /// client registration; it redirects there (with state) and falls back to "/" when none was supplied.
    /// Every application this browser session signed in to is told via OIDC Back-Channel Logout, and the session's tokens are revoked.
    /// </summary>
    [HttpGet("~/" + ProtocolEndpoints.EndSession), HttpPost("~/" + ProtocolEndpoints.EndSession), IgnoreAntiforgeryToken]
    public async Task<IActionResult> EndSession(CancellationToken ct)
    {
        await backchannelLogout.EndSessionAsync(User, ct);
        await signInManager.SignOutAsync();
        return SignOut(
            authenticationSchemes: [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme],
            properties: new AuthenticationProperties { RedirectUri = "/" });
    }

    [Authorize(AuthenticationSchemes = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)]
    [HttpGet("~/" + ProtocolEndpoints.UserInfo), HttpPost("~/" + ProtocolEndpoints.UserInfo), IgnoreAntiforgeryToken, Produces("application/json")]
    public async Task<IActionResult> UserInfo()
    {
        // Always read from the database so deactivated users stop receiving data even with an unexpired access token.
        var subject = User.GetClaim(Claims.Subject);
        var user = long.TryParse(subject, out _) ? await userManager.FindByIdAsync(subject!) : null;
        if (user is null || !user.IsActive)
        {
            return Challenge(
                authenticationSchemes: [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme],
                properties: new AuthenticationProperties(new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidToken,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "The specified access token is bound to an account that no longer exists."
                }));
        }

        var claims = new Dictionary<string, object?> { [Claims.Subject] = user.Id.ToString() };
        if (User.HasScope(Scopes.Profile))
        {
            claims[Claims.Name] = user.Name;
            claims[Claims.PreferredUsername] = user.UserName;
        }
        if (User.HasScope(Scopes.Email))
        {
            claims[Claims.Email] = user.Email;
            claims[Claims.EmailVerified] = user.EmailConfirmed;
        }
        if (User.HasScope(Scopes.Phone))
        {
            claims[Claims.PhoneNumber] = user.PhoneNumber;
            claims[Claims.PhoneNumberVerified] = user.PhoneNumberConfirmed;
        }
        if (User.HasScope(Scopes.Roles))
        {
            claims[Claims.Role] = await userManager.GetRolesAsync(user);
        }
        return Ok(claims);
    }

    /// <summary>This authorization request as a local URL, with one prompt value removed so a round trip through sign-in or consent cannot loop.</summary>
    private string AuthorizeUrlWithout(OpenIddictRequest request, string prompt)
    {
        var remaining = string.Join(" ", request.GetPromptValues().Remove(prompt));
        var parameters = (Request.HasFormContentType
                ? Request.Form.Where(p => p.Key != Parameters.Prompt)
                : Request.Query.Where(p => p.Key != Parameters.Prompt)).ToList();
        if (remaining.Length > 0)
        {
            parameters.Add(KeyValuePair.Create(Parameters.Prompt, new StringValues(remaining)));
        }
        return Request.PathBase + Request.Path + QueryString.Create(parameters);
    }

    private OpenIddictRequest GetRequest() =>
        HttpContext.GetOpenIddictServerRequest()
        ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

    /// <summary>OIDC Core 3.1.2.1 max_age, measured from the recorded sign-in time (NOT the cookie's issue time, which moves on renewal). A session whose authentication time is unknown cannot prove recency, so it must sign in again.</summary>
    private bool IsOlderThanMaxAge(OpenIddictRequest request, DateTimeOffset? authenticatedAt) =>
        request.MaxAge is { } maxAge
        && (authenticatedAt is not { } at || clock.GetUtcNow() - at > TimeSpan.FromSeconds(maxAge));
}
