using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Infrastructure.Identity;

/// <summary>Pure rules for role permissions (no I/O, unit-testable).</summary>
internal static class RolePermissionRules
{
    public const int MaxScopesPerRole = 200;

    /// <param name="knownScopes">Scopes registered through the management API (the scope table).</param>
    public static Error? Validate(string role, IReadOnlyCollection<string> scopes, IReadOnlySet<string> knownScopes)
    {
        if (string.Equals(role, AppRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase))
        {
            return ResultErrors.Forbidden("The super administrator is not limited by role permissions.");
        }
        if (scopes.Count > MaxScopesPerRole)
        {
            return ResultErrors.Validation($"A role can hold at most {MaxScopesPerRole} scopes.");
        }

        var problems = new List<string>();
        foreach (var scope in scopes)
        {
            if (!AppScopes.IsRoleControlled(scope))
            {
                problems.Add($"'{scope}' is not controlled by role permissions: standard OpenID Connect scopes and '{AppScopes.McpConnect}' are open to every signed-in user, and '{AppScopes.IdentityManage}' is only for administrators.");
            }
            else if (!knownScopes.Contains(scope))
            {
                problems.Add($"Scope '{scope}' does not exist.");
            }
        }
        return problems.Count == 0 ? null : ResultErrors.Validation("The role permissions are invalid.", problems);
    }

    public static List<string> Clean(IEnumerable<string> values) =>
        values.Select(v => v?.Trim() ?? string.Empty).Where(v => v.Length > 0).Distinct(StringComparer.Ordinal).OrderBy(v => v, StringComparer.Ordinal).ToList();
}

internal sealed class RolePermissionService(
    DotNetContext db,
    RoleManager<AspNetRole> roleManager,
    IScopeQueryService scopes,
    ISessionRevoker sessionRevoker,
    IAuditWriter audit) : IRolePermissionService
{
    public async Task<Result<RolePermissionsDto>> GetAsync(string role, CancellationToken ct = default)
    {
        var entity = await roleManager.FindByNameAsync(role);
        if (entity is null)
        {
            return ResultErrors.NotFound("Role");
        }
        return new RolePermissionsDto(entity.Name!, await CurrentAsync(entity.Id, ct));
    }

    public async Task<Result<RolePermissionsDto>> SetAsync(string role, SetRolePermissionsRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        var entity = await roleManager.FindByNameAsync(role);
        if (entity is null)
        {
            return ResultErrors.NotFound("Role");
        }

        var wanted = RolePermissionRules.Clean(request.Scopes);
        var known = (await scopes.ListAsync(ct)).Select(s => s.Name).ToHashSet(StringComparer.Ordinal);
        if (RolePermissionRules.Validate(entity.Name!, wanted, known) is { } problem)
        {
            return problem;
        }

        var existing = await db.RolePermissions.Where(p => p.RoleId == entity.Id).ToListAsync(ct);
        var removed = existing.Where(p => !wanted.Contains(p.Scope, StringComparer.Ordinal)).ToList();
        var added = wanted.Where(s => !existing.Any(p => p.Scope == s)).ToList();

        if (removed.Count > 0 || added.Count > 0)
        {
            db.RolePermissions.RemoveRange(removed);
            db.RolePermissions.AddRange(added.Select(s => new RolePermission { RoleId = entity.Id, Scope = s }));
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync("role.permissions.update", true, entity.Name,
                $"added: [{string.Join(", ", added)}]; removed: [{string.Join(", ", removed.Select(p => p.Scope).Order(StringComparer.Ordinal))}]", ct: ct);

            if (removed.Count > 0)
            {
                // Taking a permission away must work at once, not when the old access tokens expire. Only access tokens are revoked:
                // the holders' refresh tokens stay, and refreshing re-evaluates the scopes, so applications renew silently with the
                // narrower set. (Adding a permission needs nothing: it appears at the next refresh.)
                // Targeted: a member is only affected when they truly lost a scope (no other role of theirs still grants it) and only
                // their sign-ins that were granted that scope end. The rest of the role keeps working.
                var removedScopes = removed.Select(p => p.Scope).ToList();
                var holders = await db.UserRoles.Where(ur => ur.RoleId == entity.Id).Select(ur => ur.UserId).ToListAsync(ct);
                foreach (var userId in holders)
                {
                    var roles = await (from ur in db.UserRoles
                                       join r in db.Roles on ur.RoleId equals r.Id
                                       where ur.UserId == userId
                                       select r.Name!).ToListAsync(ct);
                    if (roles.Contains(AppRoles.SuperAdmin, StringComparer.OrdinalIgnoreCase))
                    {
                        continue; // never limited by role permissions
                    }
                    var stillAllowed = await AllowedScopesAsync(roles, ct); // after the change above
                    var lost = removedScopes.Where(s => !stillAllowed.Contains(s)).ToList();
                    if (lost.Count > 0)
                    {
                        await sessionRevoker.RevokeUserAccessTokensHoldingScopesAsync(userId, lost, ct);
                    }
                }
            }
        }
        return new RolePermissionsDto(entity.Name!, wanted);
    }

    public async Task<IReadOnlySet<string>> AllowedScopesAsync(IReadOnlyCollection<string> roles, CancellationToken ct = default)
    {
        if (roles.Count == 0)
        {
            return new HashSet<string>();
        }
        // One indexed query per token issuance: the scopes allowed by ANY of the user's roles.
        var normalized = roles.Select(r => roleManager.NormalizeKey(r)).ToList();
        var scopes = await db.RolePermissions
            .Where(p => normalized.Contains(p.Role!.NormalizedName!))
            .Select(p => p.Scope)
            .Distinct()
            .ToListAsync(ct);
        return scopes.ToHashSet(StringComparer.Ordinal);
    }

    private async Task<IReadOnlyList<string>> CurrentAsync(long roleId, CancellationToken ct) =>
        await db.RolePermissions.Where(p => p.RoleId == roleId).Select(p => p.Scope).OrderBy(s => s).ToListAsync(ct);
}
