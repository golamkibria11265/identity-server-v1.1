using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using IdentityServer.Application.Common;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Web.OAuth;

/// <summary>
/// Facts about one interactive sign-in that tokens must carry (OIDC Core 2): when the user authenticated (auth_time),
/// which browser session it is (sid, for back-channel logout) and how they authenticated (amr, RFC 8176: pwd, otp, mfa).
/// </summary>
public sealed record UserSession(DateTimeOffset? AuthenticatedAt, string? SessionId, IReadOnlyList<string> Methods)
{
    public static readonly UserSession None = new(null, null, []);

    /// <summary>A new sign-in happening now.</summary>
    public static UserSession Start(DateTimeOffset now, params string[] methods) =>
        new(now, Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)).TrimEnd('=').Replace('+', '-').Replace('/', '_'), methods);

    /// <summary>Reads the session facts from a cookie principal or from the principal inside a code / refresh / device token.</summary>
    public static UserSession From(ClaimsPrincipal? principal) => principal is null
        ? None
        : new(
            long.TryParse(principal.FindFirst(Claims.AuthenticationTime)?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds)
                ? DateTimeOffset.FromUnixTimeSeconds(seconds)
                : null,
            principal.FindFirst(AppClaims.SessionId)?.Value,
            principal.FindAll(Claims.AuthenticationMethodReference).Select(c => c.Value).Distinct().ToList());

    /// <summary>Claims to put on the sign-in cookie so the session remembers these facts.</summary>
    public IEnumerable<Claim> ToClaims()
    {
        if (AuthenticatedAt is { } at)
        {
            yield return new Claim(Claims.AuthenticationTime, at.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64);
        }
        if (SessionId is { } sid)
        {
            yield return new Claim(AppClaims.SessionId, sid);
        }
        foreach (var method in Methods)
        {
            yield return new Claim(Claims.AuthenticationMethodReference, method);
        }
    }
}
