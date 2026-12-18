using IdentityServer.Application.Abstractions;
using OpenIddict.Abstractions;

namespace IdentityServer.Infrastructure.Security;

/// <summary>Revokes persisted tokens/authorizations so deactivation or password changes take effect immediately.</summary>
internal sealed class OpenIddictSessionRevoker(
    IOpenIddictTokenManager tokens,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictApplicationManager applications) : ISessionRevoker
{
    public async Task RevokeUserSessionsAsync(long userId, CancellationToken ct = default)
    {
        var subject = userId.ToString();
        await foreach (var token in tokens.FindBySubjectAsync(subject, ct))
        {
            await tokens.TryRevokeAsync(token, ct);
        }
        await foreach (var authorization in authorizations.FindBySubjectAsync(subject, ct))
        {
            await authorizations.TryRevokeAsync(authorization, ct);
        }
    }

    public async Task RevokeUserAccessTokensAsync(long userId, CancellationToken ct = default)
    {
        await foreach (var token in tokens.FindBySubjectAsync(userId.ToString(), ct))
        {
            if (IsAccessToken(await tokens.GetTypeAsync(token, ct)))
            {
                await tokens.TryRevokeAsync(token, ct);
            }
        }
    }

    public async Task RevokeUserAccessTokensHoldingScopesAsync(long userId, IReadOnlyCollection<string> scopes, CancellationToken ct = default)
    {
        if (scopes.Count == 0)
        {
            return;
        }
        var subject = userId.ToString();

        // Materialise the authorizations first: revoking while a database reader is open over the same set is not allowed.
        var holding = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var authorization in authorizations.FindBySubjectAsync(subject, ct))
        {
            if (await HoldsAnyAsync(authorization, scopes, ct) && await authorizations.GetIdAsync(authorization, ct) is { } id)
            {
                holding.Add(id);
            }
        }

        var accessTokens = new List<object>();
        await foreach (var token in tokens.FindBySubjectAsync(subject, ct))
        {
            if (!IsAccessToken(await tokens.GetTypeAsync(token, ct)))
            {
                continue;
            }
            var authorizationId = await tokens.GetAuthorizationIdAsync(token, ct);
            if (authorizationId is null || holding.Contains(authorizationId))
            {
                accessTokens.Add(token);
            }
        }
        foreach (var token in accessTokens)
        {
            await tokens.TryRevokeAsync(token, ct);
        }
    }

    public async Task RevokeClientSessionsHoldingScopesAsync(string clientId, IReadOnlyCollection<string> scopes, CancellationToken ct = default)
    {
        var application = await applications.FindByClientIdAsync(clientId, ct);
        var id = application is null ? null : await applications.GetIdAsync(application, ct);
        if (id is null || scopes.Count == 0)
        {
            return;
        }

        var holding = new List<object>();
        var holdingIds = new HashSet<string>(StringComparer.Ordinal);
        await foreach (var authorization in authorizations.FindByApplicationIdAsync(id, ct))
        {
            if (await HoldsAnyAsync(authorization, scopes, ct))
            {
                holding.Add(authorization);
                if (await authorizations.GetIdAsync(authorization, ct) is { } authorizationId)
                {
                    holdingIds.Add(authorizationId);
                }
            }
        }

        var doomed = new List<object>();
        await foreach (var token in tokens.FindByApplicationIdAsync(id, ct))
        {
            var authorizationId = await tokens.GetAuthorizationIdAsync(token, ct);
            if (authorizationId is null || holdingIds.Contains(authorizationId))
            {
                doomed.Add(token);
            }
        }

        foreach (var token in doomed)
        {
            await tokens.TryRevokeAsync(token, ct);
        }
        foreach (var authorization in holding)
        {
            await authorizations.TryRevokeAsync(authorization, ct);
        }
    }

    /// <summary>
    /// OpenIddict 6+ stores the token type as an IANA URN; rows written by 5.x hold the bare hint. A database upgraded in place
    /// contains both, so both must be recognised or old access tokens would escape revocation.
    /// </summary>
    internal static bool IsAccessToken(string? type) =>
        type is OpenIddictConstants.TokenTypeIdentifiers.AccessToken or OpenIddictConstants.TokenTypeHints.AccessToken;

    /// <summary>A sign-in's grant records the scopes it was issued with (see BackchannelLogoutService.TrackAsync).</summary>
    private async Task<bool> HoldsAnyAsync(object authorization, IReadOnlyCollection<string> scopes, CancellationToken ct) =>
        (await authorizations.GetScopesAsync(authorization, ct)).Any(scopes.Contains);

    public async Task RevokeServiceTokensAsync(string clientId, CancellationToken ct = default)
    {
        var application = await applications.FindByClientIdAsync(clientId, ct);
        var id = application is null ? null : await applications.GetIdAsync(application, ct);
        if (id is null)
        {
            return;
        }
        // A service token's subject is the client id itself.
        await foreach (var token in tokens.FindAsync(subject: clientId, client: id, status: null, type: null, ct))
        {
            await tokens.TryRevokeAsync(token, ct);
        }
    }

    public async Task RevokeClientSessionsAsync(string clientId, CancellationToken ct = default)
    {
        var application = await applications.FindByClientIdAsync(clientId, ct);
        var id = application is null ? null : await applications.GetIdAsync(application, ct);
        if (id is null)
        {
            return;
        }
        await foreach (var token in tokens.FindByApplicationIdAsync(id, ct))
        {
            await tokens.TryRevokeAsync(token, ct);
        }
        await foreach (var authorization in authorizations.FindByApplicationIdAsync(id, ct))
        {
            await authorizations.TryRevokeAsync(authorization, ct);
        }
    }
}
