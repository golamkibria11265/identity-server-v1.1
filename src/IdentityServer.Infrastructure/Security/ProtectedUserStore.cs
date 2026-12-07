using System.Security.Cryptography;
using System.Text;
using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;

namespace IdentityServer.Infrastructure.Security;

/// <summary>
/// The normal ASP.NET Identity user store, except that the authenticator key and the recovery codes are encrypted at rest
/// (see <see cref="MfaSecretProtector"/>). Everything else behaves exactly as before, so UserManager needs no change.
/// </summary>
internal sealed class ProtectedUserStore(DotNetContext context, MfaSecretProtector protector, IdentityErrorDescriber? describer = null)
    : UserStore<AspNetUser, AspNetRole, DotNetContext, long, IdentityUserClaim<long>, AspNetUserRole, IdentityUserLogin<long>, IdentityUserToken<long>, IdentityRoleClaim<long>>(context, describer)
{
    // The same values ASP.NET Identity uses internally for its built-in tokens (they are private there).
    internal const string InternalLoginProvider = "[AspNetUserStore]";
    internal const string AuthenticatorKeyTokenName = "AuthenticatorKey";
    internal const string RecoveryCodeTokenName = "RecoveryCodes";

    public override Task SetAuthenticatorKeyAsync(AspNetUser user, string key, CancellationToken cancellationToken = default) =>
        base.SetAuthenticatorKeyAsync(user, protector.Protect(user.Id, key), cancellationToken);

    public override async Task<string?> GetAuthenticatorKeyAsync(AspNetUser user, CancellationToken cancellationToken = default)
    {
        var stored = await base.GetAuthenticatorKeyAsync(user, cancellationToken);
        return string.IsNullOrEmpty(stored) ? stored : protector.Unprotect(user.Id, stored);
    }

    public override Task ReplaceCodesAsync(AspNetUser user, IEnumerable<string> recoveryCodes, CancellationToken cancellationToken = default)
    {
        var codes = recoveryCodes.ToList();
        // One encrypted value holding all codes (an empty set stays empty: "no codes").
        return base.ReplaceCodesAsync(user, codes.Count == 0 ? [] : [protector.Protect(user.Id, string.Join(';', codes))], cancellationToken);
    }

    public override async Task<bool> RedeemCodeAsync(AspNetUser user, string code, CancellationToken cancellationToken = default)
    {
        var codes = await ReadCodesAsync(user, cancellationToken);
        var presented = Encoding.UTF8.GetBytes(code);
        string? match = null;
        foreach (var candidate in codes) // no early exit: the time taken must not reveal how much of a code was right
        {
            if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(candidate), presented))
            {
                match = candidate;
            }
        }
        if (match is null)
        {
            return false;
        }
        await ReplaceCodesAsync(user, codes.Where(c => c != match), cancellationToken);
        return true;
    }

    public override async Task<int> CountCodesAsync(AspNetUser user, CancellationToken cancellationToken = default) =>
        (await ReadCodesAsync(user, cancellationToken)).Count;

    private async Task<List<string>> ReadCodesAsync(AspNetUser user, CancellationToken cancellationToken)
    {
        var stored = await GetTokenAsync(user, InternalLoginProvider, RecoveryCodeTokenName, cancellationToken);
        if (string.IsNullOrEmpty(stored))
        {
            return [];
        }
        return protector.Unprotect(user.Id, stored).Split(';', StringSplitOptions.RemoveEmptyEntries).ToList();
    }
}
