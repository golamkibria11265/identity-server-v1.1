using IdentityServer.Application.Abstractions;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;

namespace IdentityServer.Infrastructure.Security;

/// <summary>Verifies the supplied password against a throw-away hash made with the same hasher, so the work matches a real check.</summary>
internal sealed class CredentialTimingGuard(IPasswordHasher<AspNetUser> hasher) : ICredentialTimingGuard
{
    private static readonly AspNetUser Decoy = new();
    private static string? _decoyHash;

    public void Equalize(string? password)
    {
        _decoyHash ??= hasher.HashPassword(Decoy, Guid.NewGuid().ToString("N"));
        _ = hasher.VerifyHashedPassword(Decoy, _decoyHash, string.IsNullOrEmpty(password) ? "-" : password);
    }
}
