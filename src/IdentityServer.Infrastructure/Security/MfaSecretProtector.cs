using Microsoft.AspNetCore.DataProtection;

namespace IdentityServer.Infrastructure.Security;

/// <summary>
/// Encrypts the two secrets behind two-step sign-in (the authenticator key and the recovery codes) with ASP.NET Data Protection.
/// The key ring lives in the database (not encrypted by a certificate), so keep database backups protected: anyone who can read the key ring
/// and the stored values can decrypt a second factor. The protector
/// is bound to the user id, so a ciphertext copied from one account to another does not decrypt. A value without the prefix is a
/// legacy plain-text value: still readable until <c>MfaSecretUpgradeSeeder</c> encrypts it at the next start.
/// </summary>
internal sealed class MfaSecretProtector(IDataProtectionProvider provider)
{
    internal const string Prefix = "dp1:";
    private const string Purpose = "IdentityServer.MfaSecrets.v1";

    public static bool IsProtected(string? value) => value is not null && value.StartsWith(Prefix, StringComparison.Ordinal);

    public string Protect(long userId, string plain) => Prefix + For(userId).Protect(plain);

    /// <summary>Plain text of a stored value; legacy plain-text values are returned as they are.</summary>
    public string Unprotect(long userId, string stored) =>
        IsProtected(stored) ? For(userId).Unprotect(stored[Prefix.Length..]) : stored;

    private IDataProtector For(long userId) =>
        provider.CreateProtector(Purpose, userId.ToString(System.Globalization.CultureInfo.InvariantCulture));
}
