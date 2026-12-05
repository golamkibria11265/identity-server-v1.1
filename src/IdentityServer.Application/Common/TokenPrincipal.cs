using System.Security.Claims;

namespace IdentityServer.Application.Common;

/// <summary>Claims this server adds to every access token it issues.</summary>
public static class AppClaims
{
    /// <summary>"user" or "client": who the token's subject is. A client id like "1001" must never be read as user 1001.</summary>
    public const string SubjectKind = "subject_kind";
    public const string UserSubject = "user";
    public const string ClientSubject = "client";

    /// <summary>OIDC "sid": identifies one browser sign-in session; carried in ID tokens and back-channel logout tokens.</summary>
    public const string SessionId = "sid";
}

/// <summary>The one place that answers "who is this principal?" for tokens, so no endpoint parses <c>sub</c> on its own.</summary>
public static class TokenPrincipal
{
    private const string SubjectClaim = "sub";

    /// <summary>A service token (client_credentials). Browser sessions and user tokens are never clients.</summary>
    public static bool IsClient(ClaimsPrincipal principal) =>
        principal.FindFirst(AppClaims.SubjectKind)?.Value == AppClaims.ClientSubject;

    /// <summary>The signed-in user's id, or null for service tokens and anything that is not a user.</summary>
    public static long? UserId(ClaimsPrincipal principal) =>
        !IsClient(principal) && long.TryParse(principal.FindFirst(SubjectClaim)?.Value, out var id) ? id : null;

    /// <summary>
    /// May this principal use the management API? Always requires the identity.manage scope, which only applications
    /// explicitly granted it can request. A service token needs nothing more; a user token additionally needs one of the
    /// given roles. So an admin's ordinary sign-in token from some other application is NOT a management credential.
    /// </summary>
    public static bool CanManage(ClaimsPrincipal principal, IEnumerable<string> roles, Func<ClaimsPrincipal, bool> hasManageScope) =>
        principal.Identity?.IsAuthenticated == true
        && hasManageScope(principal)
        && (IsClient(principal) || roles.Any(principal.IsInRole));
}
