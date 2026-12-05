namespace IdentityServer.Application.Common;

/// <summary>
/// Which of the requested scopes a signed-in user actually receives. Pure rules, no I/O.
/// RFC 6749 §3.3 allows the server to issue fewer scopes than requested, so a scope that is not allowed is left out of the
/// token (the token response lists what was granted) instead of failing the whole request.
/// </summary>
public static class ScopeEntitlements
{
    /// <param name="requested">Scopes the application asked for (already limited to what the application is allowed).</param>
    /// <param name="roles">The user's roles.</param>
    /// <param name="roleAllowed">API scopes allowed by at least one of the user's roles (role permissions).</param>
    public static IReadOnlyList<string> EffectiveUserScopes(
        IEnumerable<string> requested, IReadOnlyCollection<string> roles, IReadOnlySet<string> roleAllowed)
    {
        var isSuperAdmin = roles.Contains(AppRoles.SuperAdmin, StringComparer.OrdinalIgnoreCase);
        var isAdministrator = isSuperAdmin || roles.Contains(AppRoles.Admin, StringComparer.OrdinalIgnoreCase);

        return requested
            .Distinct(StringComparer.Ordinal)
            .Where(scope => scope switch
            {
                // A management credential: only administrators may ever carry it, whatever the application asked for.
                AppScopes.IdentityManage => isAdministrator,
                _ when !AppScopes.IsRoleControlled(scope) => true,
                // The single super administrator is not limited by role permissions.
                _ => isSuperAdmin || roleAllowed.Contains(scope)
            })
            .ToList();
    }
}
