using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Infrastructure.Clients;

internal sealed class ClientQueryService(IOpenIddictApplicationManager manager) : IClientQueryService, IClientAccessPolicy
{
    public async Task<PagedResult<ClientDto>> ListAsync(PageRequest request, CancellationToken ct = default)
    {
        var all = new List<ClientDto>();
        await foreach (var application in manager.ListAsync(null, null, ct))
        {
            all.Add(await MapAsync(application, ct));
        }

        IEnumerable<ClientDto> filtered = all;
        if (request.SafeSearch is { } search)
        {
            filtered = all.Where(c => c.ClientId.Contains(search, StringComparison.OrdinalIgnoreCase)
                                      || c.DisplayName.Contains(search, StringComparison.OrdinalIgnoreCase));
        }
        var ordered = filtered.OrderBy(c => c.ClientId, StringComparer.OrdinalIgnoreCase).ToList();
        var page = ordered.Skip(request.Skip).Take(request.SafePageSize).ToList();
        return new PagedResult<ClientDto>(page, request.SafePage, request.SafePageSize, ordered.Count);
    }

    public async Task<Result<ClientDto>> GetAsync(string clientId, CancellationToken ct = default)
    {
        var application = await manager.FindByClientIdAsync(clientId, ct);
        return application is null ? ResultErrors.NotFound("Client") : await MapAsync(application, ct);
    }

    public async Task<bool> IsEnabledAsync(string clientId, CancellationToken ct = default)
    {
        var application = await manager.FindByClientIdAsync(clientId, ct);
        return application is not null && !await IsDisabledAsync(application, ct);
    }

    private async Task<bool> IsDisabledAsync(object application, CancellationToken ct)
    {
        var properties = await manager.GetPropertiesAsync(application, ct);
        return properties.TryGetValue(ClientRules.DisabledProperty, out var value)
               && value.ValueKind == System.Text.Json.JsonValueKind.True;
    }

    private async Task<ClientDto> MapAsync(object application, CancellationToken ct)
    {
        var clientId = await manager.GetClientIdAsync(application, ct) ?? string.Empty;
        var permissions = await manager.GetPermissionsAsync(application, ct);
        var properties = await manager.GetPropertiesAsync(application, ct);
        var backchannel = properties.TryGetValue(ClientProperties.BackchannelLogoutUri, out var uri) && uri.ValueKind == System.Text.Json.JsonValueKind.String
            ? uri.GetString()
            : null;

        var applicationType = properties.TryGetValue(ClientProperties.ApplicationType, out var type) && type.ValueKind == System.Text.Json.JsonValueKind.String
            ? type.GetString()
            : null;

        var clientType = await manager.GetClientTypeAsync(application, ct) ?? ClientKind.Confidential;
        var method = clientType == ClientKind.Public ? ClientAuthMethod.None
            : properties.TryGetValue(ClientProperties.AuthenticationMethod, out var stored) && stored.ValueKind == System.Text.Json.JsonValueKind.String
                ? stored.GetString()! : ClientAuthMethod.ClientSecret;
        var settings = await manager.GetSettingsAsync(application, ct);
        int? lifetime = settings.TryGetValue(Settings.TokenLifetimes.AccessToken, out var span)
            && TimeSpan.TryParse(span, System.Globalization.CultureInfo.InvariantCulture, out var parsed) ? (int)parsed.TotalSeconds : null;
        var keys = await manager.GetJsonWebKeySetAsync(application, ct);

        return new ClientDto(
            clientId,
            await manager.GetDisplayNameAsync(application, ct) ?? clientId,
            await manager.GetClientTypeAsync(application, ct) ?? ClientKind.Confidential,
            !await IsDisabledAsync(application, ct),
            permissions.Contains(Permissions.Endpoints.Introspection),
            (await manager.GetRedirectUrisAsync(application, ct)).ToArray(),
            (await manager.GetPostLogoutRedirectUrisAsync(application, ct)).ToArray(),
            permissions.Where(p => p.StartsWith(Permissions.Prefixes.GrantType, StringComparison.Ordinal))
                .Select(p => p[Permissions.Prefixes.GrantType.Length..]).OrderBy(p => p).ToArray(),
            permissions.Where(p => p.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal))
                .Select(p => p[Permissions.Prefixes.Scope.Length..]).OrderBy(p => p).ToArray(),
            backchannel,
            applicationType,
            method,
            (await manager.GetRequirementsAsync(application, ct)).Contains(Requirements.Features.PushedAuthorizationRequests),
            lifetime,
            keys?.Keys.Select(k => k.Kid).Where(k => k is not null).ToArray(),
            await manager.HasConsentTypeAsync(application, ConsentTypes.Explicit, ct));
    }
}
