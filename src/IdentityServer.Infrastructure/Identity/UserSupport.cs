using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Infrastructure.Identity;

/// <summary>Resolves a login identifier (email or mobile number) to a user without throwing on duplicates.</summary>
public interface IUserLookup
{
    Task<AspNetUser?> FindByIdentifierAsync(string identifier, CancellationToken ct = default);
}

internal sealed class UserLookup(UserManager<AspNetUser> userManager) : IUserLookup
{
    public async Task<AspNetUser?> FindByIdentifierAsync(string identifier, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(identifier))
        {
            return null;
        }
        var trimmed = identifier.Trim();

        if (trimmed.Contains('@'))
        {
            var normalized = userManager.NormalizeEmail(trimmed);
            var matches = await userManager.Users.Where(u => u.NormalizedEmail == normalized).Take(2).ToListAsync(ct);
            // Ambiguous (legacy duplicate emails) is treated as "not found" rather than guessing.
            return matches.Count == 1 ? matches[0] : null;
        }
        return await userManager.FindByNameAsync(trimmed);
    }
}

internal static class UserMapper
{
    public static async Task<UserDto> ToDtoAsync(UserManager<AspNetUser> userManager, AspNetUser user)
    {
        var roles = await userManager.GetRolesAsync(user);
        var lockedOut = await userManager.IsLockedOutAsync(user);
        return new UserDto(
            user.Id, user.Name, user.UserName, user.Email, user.EmailConfirmed,
            user.PhoneNumber, user.PhoneNumberConfirmed, user.IsActive, user.Status,
            user.TwoFactorEnabled, lockedOut, user.LockoutEnd, user.CreatedAtUtc, user.LastLoginAtUtc,
            user.TrxLimitPackageId, user.TrxFeePackageId, roles.OrderBy(r => r).ToArray());
    }

    public static Error ToError(IdentityResult result, string message = "The operation failed.") =>
        ResultErrors.Validation(message, result.Errors.Select(e => e.Description));
}

/// <summary>
/// The role hierarchy, enforced where the data changes (not only on screens):
///   superadmin - exactly one, seeded at first start; can do everything, creates admins and users;
///   admin      - created by the super administrator; manages ordinary users only;
///   user       - ordinary account.
/// Because every user-changing service calls this, the rules hold for the API and the admin panel alike.
/// </summary>
internal sealed class UserGovernance(UserManager<AspNetUser> userManager, IActorContext actor)
{
    private static string Normalize(string role) => role.Trim().ToLowerInvariant();

    /// <summary>May the actor grant these roles, given the roles the target already holds?</summary>
    public Error? CheckAssignable(IEnumerable<string> requestedRoles, IEnumerable<string> currentRoles)
    {
        var requested = requestedRoles.Select(Normalize).ToHashSet();
        var current = currentRoles.Select(Normalize).ToHashSet();

        if (requested.Contains(AppRoles.SuperAdmin) && !current.Contains(AppRoles.SuperAdmin))
        {
            return ResultErrors.Forbidden("There is exactly one super administrator, created at first start. The role cannot be assigned.");
        }
        if (requested.Contains(AppRoles.Admin) && !current.Contains(AppRoles.Admin) && !actor.HasFullAccess)
        {
            return ResultErrors.Forbidden("Only the super administrator can create or promote administrators.");
        }
        return null;
    }

    /// <summary>May the actor change this account at all?</summary>
    public async Task<Error?> CheckCanManageAsync(AspNetUser target)
    {
        var roles = (await userManager.GetRolesAsync(target)).Select(Normalize).ToHashSet();

        if (roles.Contains(AppRoles.SuperAdmin))
        {
            // Even a trusted service may not touch it: the super administrator account is theirs alone.
            return actor.IsSuperAdmin && actor.UserId == target.Id
                ? null
                : ResultErrors.Forbidden("Only the super administrator can modify the super administrator account.");
        }
        if (roles.Contains(AppRoles.Admin))
        {
            return actor.HasFullAccess
                ? null
                : ResultErrors.Forbidden("Only the super administrator can manage administrator accounts.");
        }
        return null;
    }

    /// <summary>The single super administrator can never be removed, deactivated or demoted - that would lock everyone out.</summary>
    public async Task<Error?> CheckNotSuperAdminAsync(AspNetUser target, string action) =>
        await userManager.IsInRoleAsync(target, AppRoles.SuperAdmin)
            ? ResultErrors.Conflict($"The super administrator cannot be {action}.")
            : null;
}
