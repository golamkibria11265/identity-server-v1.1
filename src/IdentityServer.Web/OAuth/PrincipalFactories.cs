using System.Collections.Immutable;
using System.Security.Claims;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Web.OAuth;

public interface IUserPrincipalFactory
{
    /// <param name="scopes">
    /// The scopes requested. The token receives only those the user is entitled to (role permissions), and the audiences
    /// (resources) are resolved from the scopes actually granted, never from the ones that were dropped.
    /// </param>
    /// <param name="session">The interactive sign-in behind this token: becomes auth_time, sid and amr in the ID token (OIDC Core 2).</param>
    Task<ClaimsPrincipal> CreateAsync(AspNetUser user, IEnumerable<string> scopes, UserSession? session = null);
}

public interface IClientPrincipalFactory
{
    ClaimsPrincipal Create(string clientId, string displayName, IEnumerable<string> scopes, IEnumerable<string> resources);
}

/// <summary>
/// Single place that decides which claims a user token carries and where each claim may appear.
/// Least-privilege: personal data goes into the identity token only when the matching scope was granted.
/// </summary>
internal sealed class UserPrincipalFactory(
    UserManager<AspNetUser> userManager,
    IRolePermissionService rolePermissions,
    IScopeQueryService scopeQueries) : IUserPrincipalFactory
{
    public const string SecurityStampClaim = "security_stamp";

    public async Task<ClaimsPrincipal> CreateAsync(AspNetUser user, IEnumerable<string> scopes, UserSession? session = null)
    {
        var identity = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme, Claims.Name, Claims.Role);
        var roles = await userManager.GetRolesAsync(user);

        // Requested ∩ what the user's roles allow (the application's own allowed scopes were already enforced by OpenIddict).
        // This runs on every code redemption AND every refresh, so a change to a role's permissions applies at the next refresh.
        var roleAllowed = await rolePermissions.AllowedScopesAsync(roles.ToList());
        var grantedScopes = ScopeEntitlements.EffectiveUserScopes(scopes, roles.ToList(), roleAllowed);
        var resources = await scopeQueries.ResolveResourcesAsync(grantedScopes);

        identity.SetClaim(Claims.Subject, user.Id.ToString())
                .SetClaim(AppClaims.SubjectKind, AppClaims.UserSubject)
                .SetClaim(Claims.Name, user.Name)
                .SetClaim(Claims.PreferredUsername, user.UserName)
                .SetClaim(Claims.Email, user.Email)
                .SetClaim(Claims.PhoneNumber, user.PhoneNumber)
                .SetClaim(SecurityStampClaim, await userManager.GetSecurityStampAsync(user));

        if (user.Email is not null)
        {
            identity.AddClaim(new Claim(Claims.EmailVerified, user.EmailConfirmed ? "true" : "false", ClaimValueTypes.Boolean));
        }
        identity.SetClaims(Claims.Role, roles.ToImmutableArray());

        // auth_time (JSON number; required whenever max_age was requested), sid (back-channel logout) and amr (pwd/otp/mfa).
        identity.AddClaims((session ?? UserSession.None).ToClaims());

        var principal = new ClaimsPrincipal(identity);
        principal.SetScopes(grantedScopes);
        principal.SetResources(resources);
        principal.SetDestinations(claim => Destinations(claim, principal));
        return principal;
    }

    private static IEnumerable<string> Destinations(Claim claim, ClaimsPrincipal principal)
    {
        // Access tokens are signed but NOT encrypted, so every API and app that sees one can read it:
        // personal data goes in only when the matching scope was granted.
        switch (claim.Type)
        {
            case Claims.Subject:
                yield return Destinations_.AccessToken;
                yield return Destinations_.IdentityToken;
                break;
            case AppClaims.SubjectKind:
                yield return Destinations_.AccessToken;
                break;
            case Claims.Name or Claims.PreferredUsername:
                if (principal.HasScope(Scopes.Profile))
                {
                    yield return Destinations_.AccessToken;
                    yield return Destinations_.IdentityToken;
                }
                break;
            case Claims.Email or Claims.EmailVerified:
                if (principal.HasScope(Scopes.Email))
                {
                    yield return Destinations_.AccessToken;
                    yield return Destinations_.IdentityToken;
                }
                break;
            case Claims.PhoneNumber:
                if (principal.HasScope(Scopes.Phone))
                {
                    yield return Destinations_.AccessToken;
                    yield return Destinations_.IdentityToken;
                }
                break;
            case Claims.Role:
                yield return Destinations_.AccessToken;
                if (principal.HasScope(Scopes.Roles)) yield return Destinations_.IdentityToken;
                break;
            case Claims.AuthenticationTime or AppClaims.SessionId or Claims.AuthenticationMethodReference:
                yield return Destinations_.IdentityToken;
                break;
            default:
                // e.g. security_stamp: kept only inside refresh tokens / authorization codes, never exposed in JWTs.
                yield break;
        }
    }

    private static class Destinations_
    {
        public const string AccessToken = OpenIddictConstants.Destinations.AccessToken;
        public const string IdentityToken = OpenIddictConstants.Destinations.IdentityToken;
    }
}

internal sealed class ClientPrincipalFactory : IClientPrincipalFactory
{
    public ClaimsPrincipal Create(string clientId, string displayName, IEnumerable<string> scopes, IEnumerable<string> resources)
    {
        var identity = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme, Claims.Name, Claims.Role);
        identity.SetClaim(Claims.Subject, clientId)
                .SetClaim(AppClaims.SubjectKind, AppClaims.ClientSubject)
                .SetClaim(Claims.Name, displayName);

        var principal = new ClaimsPrincipal(identity);
        principal.SetScopes(scopes);
        principal.SetResources(resources);
        principal.SetDestinations(_ => [OpenIddictConstants.Destinations.AccessToken]);
        return principal;
    }
}
