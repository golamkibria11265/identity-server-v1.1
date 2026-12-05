using IdentityServer.Application.Contracts;

namespace IdentityServer.Application.Abstractions;

/// <summary>Who is performing the current operation. Business rules (not just screens) depend on it.</summary>
public interface IActorContext
{
    long? UserId { get; }

    /// <summary>No HTTP request: start-up seeders, background jobs and automated tests.</summary>
    bool IsSystem { get; }

    bool IsSuperAdmin { get; }
    bool IsAdmin { get; }

    /// <summary>A service client (client_credentials) holding the identity.manage scope.</summary>
    bool IsTrustedService { get; }

    /// <summary>Super administrator, trusted service or the system itself: may manage admin accounts.</summary>
    bool HasFullAccess => IsSystem || IsSuperAdmin || IsTrustedService;
}

/// <summary>Which roles the current actor may hand out. `superadmin` is never assignable; `admin` only with full access.</summary>
public interface IRoleAssignmentPolicy
{
    Task<IReadOnlyList<RoleDto>> AssignableRolesAsync(CancellationToken ct = default);
}
