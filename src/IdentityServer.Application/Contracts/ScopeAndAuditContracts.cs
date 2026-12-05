using System.ComponentModel.DataAnnotations;

namespace IdentityServer.Application.Contracts;

public sealed record ScopeDto(string Name, string? DisplayName, string? Description, IReadOnlyList<string> Resources, bool IsProtected);

public sealed class SaveScopeRequest
{
    [Required, RegularExpression(@"^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$", ErrorMessage = "Scope names are 2-100 chars: letters, digits, '.', '_', ':', '-' (no spaces).")]
    public string Name { get; set; } = string.Empty;
    [StringLength(150)] public string? DisplayName { get; set; }
    [StringLength(500)] public string? Description { get; set; }

    /// <summary>Audiences (resource servers) that will appear in the `aud` claim when this scope is granted.</summary>
    public List<string> Resources { get; set; } = [];
}

public sealed record AuditLogDto(
    long Id,
    DateTime TimestampUtc,
    string Action,
    bool Success,
    string? ActorId,
    string? Target,
    string? IpAddress,
    string? CorrelationId,
    string? Details);

public sealed record AuditQuery(string? Action = null, string? Actor = null, bool? Success = null, int Page = 1, int PageSize = 50);
