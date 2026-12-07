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
            if (await tokens.GetTypeAsync(token, ct) == OpenIddictConstants.TokenTypeHints.AccessToken)
            {
                await tokens.TryRevokeAsync(token, ct);
            }
        }
    }

    public async Task RevokeServiceTokensAsync(string clientId, CancellationToken ct = default)
    {
        var application = await applications.FindByClientIdAsync(clientId, ct);
        var id = application is null ? null : await applications.GetIdAsync(application, ct);
        if (id is null)
        {
            return;
        }
        // A service token's subject is the client id itself.
        await foreach (var token in tokens.FindAsync(subject: clientId, client: id, ct))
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
