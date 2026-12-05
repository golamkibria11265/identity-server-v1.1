using System.ComponentModel.DataAnnotations;

namespace IdentityServer.Application.Contracts;

/// <summary>The API scopes a role may receive in a user token. A scope that is not listed is off for that role.</summary>
public sealed record RolePermissionsDto(string Role, IReadOnlyList<string> Scopes);

/// <summary>Replaces the complete set of scopes the role may receive (an empty list switches every scope off).</summary>
public sealed class SetRolePermissionsRequest
{
    [Required] public List<string> Scopes { get; set; } = [];
}
