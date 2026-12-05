using System.ComponentModel.DataAnnotations;
using IdentityServer.Application.Common;

namespace IdentityServer.Application.Contracts;

/// <summary>Public projection of a user. Never contains the password hash or security stamp.</summary>
public sealed record UserDto(
    long Id,
    string Name,
    string? UserName,
    string? Email,
    bool EmailConfirmed,
    string? PhoneNumber,
    bool PhoneNumberConfirmed,
    bool IsActive,
    string? Status,
    bool TwoFactorEnabled,
    bool IsLockedOut,
    DateTimeOffset? LockoutEnd,
    DateTime CreatedAtUtc,
    DateTime? LastLoginAtUtc,
    long? TrxLimitPackageId,
    long? TrxFeePackageId,
    IReadOnlyList<string> Roles);

public sealed class CreateUserRequest
{
    [Required, StringLength(100, MinimumLength = 2)] public string Name { get; set; } = string.Empty;
    [Required, EmailAddress, StringLength(256)] public string Email { get; set; } = string.Empty;
    [Required, RegularExpression(Constants.PhonePattern, ErrorMessage = "MobileNumber must be 8-15 digits, optionally starting with +.")]
    public string MobileNumber { get; set; } = string.Empty;
    [Required, StringLength(128)] public string Password { get; set; } = string.Empty;
    public List<string> Roles { get; set; } = [];
    public bool IsActive { get; set; } = true;
    public long? TrxLimitPackageId { get; set; }
    public long? TrxFeePackageId { get; set; }
}

public sealed class UpdateUserRequest
{
    [StringLength(100, MinimumLength = 2)] public string? Name { get; set; }
    [EmailAddress, StringLength(256)] public string? Email { get; set; }
    [RegularExpression(Constants.PhonePattern, ErrorMessage = "MobileNumber must be 8-15 digits, optionally starting with +.")]
    public string? MobileNumber { get; set; }
    [StringLength(50)] public string? Status { get; set; }
    public long? TrxLimitPackageId { get; set; }
    public long? TrxFeePackageId { get; set; }
}

public sealed class UpdateProfileRequest
{
    [Required, StringLength(100, MinimumLength = 2)] public string Name { get; set; } = string.Empty;
}

public sealed class ChangePasswordRequest
{
    [Required, StringLength(128)] public string CurrentPassword { get; set; } = string.Empty;
    [Required, StringLength(128)] public string NewPassword { get; set; } = string.Empty;
}

public sealed class ResetPasswordRequest
{
    [Required, StringLength(128)] public string NewPassword { get; set; } = string.Empty;
}

public sealed class ForgotPasswordRequest
{
    /// <summary>Email address or mobile number.</summary>
    [Required, StringLength(256)] public string Identifier { get; set; } = string.Empty;
}

public sealed class CompletePasswordResetRequest
{
    [Required, StringLength(256)] public string Identifier { get; set; } = string.Empty;
    [Required, StringLength(2048)] public string Token { get; set; } = string.Empty;
    [Required, StringLength(128)] public string NewPassword { get; set; } = string.Empty;
}

public sealed class SetRolesRequest
{
    [Required] public List<string> Roles { get; set; } = [];
}

public sealed class SetStatusRequest
{
    public bool IsActive { get; set; }
}

/// <summary>Body of POST /api/v1/users/lookup: the number travels in the body, never in the URL (keeps it out of access logs).</summary>
public sealed class UserLookupRequest
{
    [Required, StringLength(32, MinimumLength = 6)] public string MobileNumber { get; set; } = string.Empty;
}

public sealed record RoleDto(long Id, string Name, int UserCount);

public sealed class CreateRoleRequest
{
    [Required, RegularExpression(@"^[a-z][a-z0-9_.-]{1,49}$", ErrorMessage = "Role names are lowercase letters, digits, '_', '.', '-' (2-50 chars).")]
    public string Name { get; set; } = string.Empty;
}
