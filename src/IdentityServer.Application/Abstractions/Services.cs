using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;

namespace IdentityServer.Application.Abstractions;

// ---- Users (split by reason-to-change: reading, lifecycle, credentials, roles, self-service) ----

public interface IUserQueryService
{
    Task<Result<UserDto>> GetByIdAsync(long id, CancellationToken ct = default);
    Task<Result<UserDto>> GetByMobileAsync(string mobile, CancellationToken ct = default);
    Task<PagedResult<UserDto>> ListAsync(PageRequest request, CancellationToken ct = default);
}

public interface IUserCommandService
{
    Task<Result<UserDto>> CreateAsync(CreateUserRequest request, CancellationToken ct = default);
    Task<Result<UserDto>> UpdateAsync(long id, UpdateUserRequest request, CancellationToken ct = default);
    Task<Result> SetActiveAsync(long id, bool isActive, CancellationToken ct = default);
    Task<Result> UnlockAsync(long id, CancellationToken ct = default);
    Task<Result> DeleteAsync(long id, CancellationToken ct = default);

    /// <summary>Lost phone: disables the authenticator, invalidates its key and recovery codes, revokes sessions. The user enrols again at next sign-in.</summary>
    Task<Result> ResetMfaAsync(long id, CancellationToken ct = default);
}

public interface IUserRoleService
{
    Task<Result<UserDto>> SetRolesAsync(long id, IReadOnlyCollection<string> roles, CancellationToken ct = default);
}

public interface IPasswordService
{
    Task<Result> ChangeAsync(long userId, ChangePasswordRequest request, CancellationToken ct = default);
    Task<Result> AdminResetAsync(long userId, ResetPasswordRequest request, CancellationToken ct = default);
    /// <summary>Always completes without revealing whether the identifier exists (anti-enumeration).</summary>
    Task RequestResetAsync(ForgotPasswordRequest request, CancellationToken ct = default);
    Task<Result> CompleteResetAsync(CompletePasswordResetRequest request, CancellationToken ct = default);
}

public interface IProfileService
{
    Task<Result<UserDto>> UpdateAsync(long userId, UpdateProfileRequest request, CancellationToken ct = default);
}

public interface IRoleService
{
    Task<IReadOnlyList<RoleDto>> ListAsync(CancellationToken ct = default);
    Task<Result<RoleDto>> CreateAsync(CreateRoleRequest request, CancellationToken ct = default);
    Task<Result> DeleteAsync(string name, CancellationToken ct = default);
}

/// <summary>Which API scopes each role may receive (role-based access control at the authorization server).</summary>
public interface IRolePermissionService
{
    Task<Result<RolePermissionsDto>> GetAsync(string role, CancellationToken ct = default);

    /// <summary>Replaces the role's scope set. Audited with the scopes added and removed.</summary>
    Task<Result<RolePermissionsDto>> SetAsync(string role, SetRolePermissionsRequest request, CancellationToken ct = default);

    /// <summary>The API scopes allowed by at least one of the given roles (used when a user token is issued or refreshed).</summary>
    Task<IReadOnlySet<string>> AllowedScopesAsync(IReadOnlyCollection<string> roles, CancellationToken ct = default);
}

// ---- Clients (applications that use this identity server) ----

public interface IClientQueryService
{
    Task<PagedResult<ClientDto>> ListAsync(PageRequest request, CancellationToken ct = default);
    Task<Result<ClientDto>> GetAsync(string clientId, CancellationToken ct = default);
}

public interface IClientCommandService
{
    Task<Result<ClientSecretResult>> RegisterAsync(RegisterClientRequest request, CancellationToken ct = default);
    Task<Result<ClientDto>> UpdateAsync(string clientId, UpdateClientRequest request, CancellationToken ct = default);
    Task<Result<ClientSecretResult>> RotateSecretAsync(string clientId, CancellationToken ct = default);
    Task<Result> SetEnabledAsync(string clientId, bool enabled, CancellationToken ct = default);
    Task<Result> DeleteAsync(string clientId, CancellationToken ct = default);
}

/// <summary>Cheap runtime check used by the OAuth endpoints; kept separate from admin CRUD (ISP).</summary>
public interface IClientAccessPolicy
{
    Task<bool> IsEnabledAsync(string clientId, CancellationToken ct = default);
}

// ---- Scopes / audiences ----

public interface IScopeQueryService
{
    Task<IReadOnlyList<ScopeDto>> ListAsync(CancellationToken ct = default);
    Task<Result<ScopeDto>> GetAsync(string name, CancellationToken ct = default);
    Task<IReadOnlyList<string>> ResolveResourcesAsync(IEnumerable<string> scopes, CancellationToken ct = default);
}

public interface IScopeCommandService
{
    Task<Result<ScopeDto>> CreateAsync(SaveScopeRequest request, CancellationToken ct = default);
    Task<Result<ScopeDto>> UpdateAsync(string name, SaveScopeRequest request, CancellationToken ct = default);
    Task<Result> DeleteAsync(string name, CancellationToken ct = default);
}

// ---- Auditing ----

public interface IAuditWriter
{
    /// <summary>Records who did what. Actor, IP and correlation id are taken from the ambient request context.</summary>
    Task WriteAsync(string action, bool success, string? target = null, string? details = null, string? actorOverride = null, CancellationToken ct = default);
}

public interface IAuditReader
{
    Task<PagedResult<AuditLogDto>> QueryAsync(AuditQuery query, CancellationToken ct = default);
}

// ---- Cross-cutting ports (implemented in Infrastructure/Web, depended on via abstraction: DIP) ----

public interface IRequestContext
{
    string? IpAddress { get; }
    string? CorrelationId { get; }
    string? ActorId { get; }
}

public interface ISessionRevoker
{
    Task RevokeUserSessionsAsync(long userId, CancellationToken ct = default);

    /// <summary>
    /// Revokes only the user's access tokens. Their refresh tokens (and so their sign-in) stay, and a refresh re-evaluates the scopes,
    /// so applications renew silently with the new permissions while the old, wider access tokens stop working at once.
    /// </summary>
    Task RevokeUserAccessTokensAsync(long userId, CancellationToken ct = default);

    /// <summary>
    /// Like <see cref="RevokeUserAccessTokensAsync"/>, but only for the user's sign-ins that were granted one of <paramref name="scopes"/>.
    /// A sign-in with no recorded grant (device flow) cannot be checked, so its access tokens are revoked to be safe.
    /// </summary>
    Task RevokeUserAccessTokensHoldingScopesAsync(long userId, IReadOnlyCollection<string> scopes, CancellationToken ct = default);

    /// <summary>
    /// Ends (access AND refresh tokens) only the sign-ins at this application that were granted one of <paramref name="scopes"/>;
    /// other users of the same application, whatever their role, stay signed in. Tokens with no recorded grant (device flow, service
    /// tokens) cannot be checked and are revoked to be safe.
    /// </summary>
    Task RevokeClientSessionsHoldingScopesAsync(string clientId, IReadOnlyCollection<string> scopes, CancellationToken ct = default);

    Task RevokeClientSessionsAsync(string clientId, CancellationToken ct = default);

    /// <summary>Revokes only the tokens the client obtained for itself (client_credentials), not its users' sessions.</summary>
    Task RevokeServiceTokensAsync(string clientId, CancellationToken ct = default);
}

public interface IUserNotifier
{
    /// <summary>Deliver a password-reset token out-of-band (SMS gateway / email). Never log the token.</summary>
    Task SendPasswordResetAsync(UserDto user, string token, CancellationToken ct = default);

    /// <summary>
    /// Tell the user, out-of-band (SMS / email), that their two-step sign-in changed. This is the user's main defence against
    /// account takeover: someone who weakens the account must not be able to do it silently. Never include codes or keys.
    /// </summary>
    Task SendSecurityNoticeAsync(UserDto user, SecurityNotice notice, CancellationToken ct = default);
}

public interface IDataSeeder
{
    int Order { get; }
    Task SeedAsync(CancellationToken ct);
}

/// <summary>What changed on an account's two-step sign-in (see <see cref="IUserNotifier.SendSecurityNoticeAsync"/>).</summary>
public enum SecurityNotice
{
    TwoFactorEnabled,
    TwoFactorDisabled,
    RecoveryCodesRegenerated,
    TwoFactorResetByAdministrator
}

/// <summary>Best-effort delivery of <see cref="SecurityNotice"/>s: a failing gateway never fails or undoes the security change.</summary>
public interface ISecurityNotices
{
    Task SendAsync(long userId, SecurityNotice notice, CancellationToken ct = default);
}

/// <summary>
/// Checks a code from the user's authenticator app (RFC 6238 TOTP) and accepts each code only once (RFC 6238 section 5.2,
/// PCI-DSS 8.5.1: not susceptible to replay). A correct code that was already used, or is older than one already used, is refused.
/// </summary>
public interface IAuthenticatorVerifier
{
    Task<bool> VerifyAsync(long userId, string code, CancellationToken ct = default);
}
