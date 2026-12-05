using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;

namespace IdentityServer.Infrastructure.Identity;

/// <summary>Single source of truth for "which roles may I hand out?", used to build the role pickers in the admin panel.</summary>
internal sealed class RoleAssignmentPolicy(IRoleService roles, IActorContext actor) : IRoleAssignmentPolicy
{
    public async Task<IReadOnlyList<RoleDto>> AssignableRolesAsync(CancellationToken ct = default)
    {
        var all = await roles.ListAsync(ct);
        return all
            .Where(r => r.Name != AppRoles.SuperAdmin)                          // never assignable: there is only one
            .Where(r => r.Name != AppRoles.Admin || actor.HasFullAccess)        // only the super administrator creates admins
            .ToList();
    }
}
