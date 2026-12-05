using System.Security.Claims;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using OpenIddict.Abstractions;

namespace IdentityServer.Infrastructure.Security;

/// <summary>
/// Reads the caller's roles/scope from the authenticated principal of the current request. Works for both
/// the admin panel (cookie session) and the API (bearer token), because both put roles in the same claim type.
/// With no HTTP request at all (seeders, background jobs, tests) the actor is the system itself.
/// </summary>
internal sealed class HttpActorContext(IHttpContextAccessor accessor) : IActorContext
{
    private ClaimsPrincipal? Principal =>
        accessor.HttpContext?.User is { Identity.IsAuthenticated: true } user ? user : null;

    public bool IsSystem => accessor.HttpContext is null;

    public long? UserId => Principal is { } p ? TokenPrincipal.UserId(p) : null;

    public bool IsSuperAdmin => Principal?.IsInRole(AppRoles.SuperAdmin) == true;

    public bool IsAdmin => Principal?.IsInRole(AppRoles.Admin) == true;

    // Only a SERVICE token with identity.manage is "trusted". A user token carrying the scope still acts as that user,
    // limited by their own role (an admin stays an admin).
    public bool IsTrustedService => Principal is { } p && TokenPrincipal.IsClient(p) && p.HasScope(AppScopes.IdentityManage);
}
