using System.Collections.Immutable;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Web.OAuth;

/// <summary>
/// Remembers which permissions a user approved for a third-party application. A consent is a PERMANENT OpenIddict authorization
/// (the per-sign-in tracking uses ad-hoc ones), so it survives sign-out and is revoked when the application loses the scope or
/// the user's sessions are revoked.
/// </summary>
public interface IConsentStore
{
    /// <summary>True when the application is registered with explicit consent (third-party applications).</summary>
    Task<bool> IsRequiredAsync(string clientId, CancellationToken ct);

    /// <summary>True when the user already approved at least these scopes for this application.</summary>
    Task<bool> HasConsentAsync(string clientId, string subject, IReadOnlyCollection<string> scopes, CancellationToken ct);

    /// <summary>Records the user's approval of these scopes.</summary>
    Task GrantAsync(string clientId, string subject, IReadOnlyCollection<string> scopes, CancellationToken ct);
}

internal sealed class ConsentStore(
    IOpenIddictApplicationManager applications,
    IOpenIddictAuthorizationManager authorizations,
    TimeProvider clock) : IConsentStore
{
    public async Task<bool> IsRequiredAsync(string clientId, CancellationToken ct) =>
        await applications.FindByClientIdAsync(clientId, ct) is { } application
        && await applications.HasConsentTypeAsync(application, ConsentTypes.Explicit, ct);

    public async Task<bool> HasConsentAsync(string clientId, string subject, IReadOnlyCollection<string> scopes, CancellationToken ct)
    {
        var application = await applications.FindByClientIdAsync(clientId, ct);
        var applicationId = application is null ? null : await applications.GetIdAsync(application, ct);
        if (applicationId is null)
        {
            return false;
        }
        // FindAsync returns the grants whose scope set contains every requested scope.
        await foreach (var _ in authorizations.FindAsync(subject, applicationId, Statuses.Valid, AuthorizationTypes.Permanent, scopes.ToImmutableArray(), ct))
        {
            return true;
        }
        return false;
    }

    public async Task GrantAsync(string clientId, string subject, IReadOnlyCollection<string> scopes, CancellationToken ct)
    {
        var application = await applications.FindByClientIdAsync(clientId, ct)
                          ?? throw new InvalidOperationException($"Unknown client '{clientId}'.");
        var descriptor = new OpenIddictAuthorizationDescriptor
        {
            ApplicationId = await applications.GetIdAsync(application, ct),
            CreationDate = clock.GetUtcNow(),
            Status = Statuses.Valid,
            Subject = subject,
            Type = AuthorizationTypes.Permanent
        };
        descriptor.Scopes.UnionWith(scopes);
        await authorizations.CreateAsync(descriptor, ct);
    }
}

/// <summary>What the consent page needs to know, sealed so a link cannot be edited to show or record something else.</summary>
public sealed record ConsentTicketData(string ClientId, string UserId, IReadOnlyList<string> Scopes, string? RedirectUri, string? State, string ReturnUrl);

/// <summary>Seals <see cref="ConsentTicketData"/> into a short-lived, tamper-proof token (ASP.NET Core data protection, bound to this purpose).</summary>
public sealed class ConsentTickets(Microsoft.AspNetCore.DataProtection.IDataProtectionProvider provider)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);
    private readonly Microsoft.AspNetCore.DataProtection.IDataProtector _protector =
        Microsoft.AspNetCore.DataProtection.DataProtectionCommonExtensions.CreateProtector(provider, "IdentityServer.ConsentTicket.v1");

    public string Protect(ConsentTicketData data) =>
        Microsoft.AspNetCore.DataProtection.DataProtectionAdvancedExtensions.Protect(
            Microsoft.AspNetCore.DataProtection.DataProtectionAdvancedExtensions.ToTimeLimitedDataProtector(_protector),
            System.Text.Json.JsonSerializer.Serialize(data), Lifetime);

    public ConsentTicketData? Unprotect(string? ticket)
    {
        if (string.IsNullOrEmpty(ticket))
        {
            return null;
        }
        try
        {
            var json = Microsoft.AspNetCore.DataProtection.DataProtectionAdvancedExtensions.Unprotect(
                Microsoft.AspNetCore.DataProtection.DataProtectionAdvancedExtensions.ToTimeLimitedDataProtector(_protector), ticket, out _);
            return System.Text.Json.JsonSerializer.Deserialize<ConsentTicketData>(json);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return null; // tampered, expired or from another purpose
        }
    }
}
