using IdentityServer.Application.Abstractions;
using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Infrastructure.Seeding;

/// <summary>
/// One-time upgrade: authenticator keys and recovery codes stored in plain text by earlier versions are encrypted at startup.
/// Safe to run on every start: values that already carry the prefix are left alone.
/// </summary>
internal sealed class MfaSecretUpgradeSeeder(DotNetContext db, MfaSecretProtector protector, ILogger<MfaSecretUpgradeSeeder> logger) : IDataSeeder
{
    public int Order => 40;

    public async Task SeedAsync(CancellationToken ct)
    {
        var tokens = await db.UserTokens
            .Where(t => t.LoginProvider == ProtectedUserStore.InternalLoginProvider
                && (t.Name == ProtectedUserStore.AuthenticatorKeyTokenName || t.Name == ProtectedUserStore.RecoveryCodeTokenName)
                && t.Value != null && !t.Value.StartsWith(MfaSecretProtector.Prefix))
            .ToListAsync(ct);
        foreach (var token in tokens)
        {
            token.Value = protector.Protect(token.UserId, token.Value!);
        }
        if (tokens.Count > 0)
        {
            await db.SaveChangesAsync(ct);
            logger.LogInformation("Encrypted {Count} stored two-step sign-in secret(s) that were still in plain text.", tokens.Count);
        }
    }
}
