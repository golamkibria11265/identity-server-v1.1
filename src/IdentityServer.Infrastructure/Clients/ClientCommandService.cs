using System.Security.Cryptography;
using System.Text.Json;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Infrastructure.Clients;

internal sealed class ClientCommandService(
    IOpenIddictApplicationManager manager,
    IClientQueryService queries,
    IScopeQueryService scopes,
    ISessionRevoker sessionRevoker,
    IAuditWriter audit) : IClientCommandService
{
    public async Task<Result<ClientSecretResult>> RegisterAsync(RegisterClientRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }

        var clientType = request.ClientType.Trim().ToLowerInvariant();
        var grants = ClientRules.Clean(request.GrantTypes);
        var redirects = ClientRules.Clean(request.RedirectUris);
        var postLogout = ClientRules.Clean(request.PostLogoutRedirectUris);
        var applicationType = ClientRules.CleanApplicationType(request.ApplicationType);
        // A typed application starts with its baseline (an MCP app: openid + mcp:connect) so it can connect right away;
        // anything beyond that is allowed later by an administrator.
        var scopeNames = ClientRules.Clean(request.Scopes.Concat(ApplicationType.BaselineScopes(applicationType)));

        var rules = ClientRules.Validate(clientType, grants, redirects, postLogout, scopeNames, await KnownScopesAsync(ct), applicationType);
        if (rules is not null)
        {
            return rules;
        }
        if (ClientRules.BackchannelUriProblem(request.BackchannelLogoutUri) is { } backchannelProblem)
        {
            return ResultErrors.Validation("The client definition is invalid.", [backchannelProblem]);
        }
        var method = clientType == ClientKind.Public
            ? ClientAuthMethod.None
            : string.IsNullOrWhiteSpace(request.AuthenticationMethod) ? ClientAuthMethod.ClientSecret : request.AuthenticationMethod.Trim().ToLowerInvariant();
        var profileProblems = ClientRules.SecurityProfileProblems(
            clientType, request.AuthenticationMethod, request.JsonWebKeySet, request.ClientSecret is not null,
            request.AccessTokenLifetimeSeconds, request.RequirePushedAuthorization, grants, request.RequireConsent).ToList();
        if (profileProblems.Count > 0)
        {
            return ResultErrors.Validation("The client definition is invalid.", profileProblems);
        }
        if (await manager.FindByClientIdAsync(request.ClientId, ct) is not null)
        {
            return ResultErrors.Conflict("A client with this ClientId already exists.");
        }

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = request.ClientId.Trim(),
            DisplayName = request.DisplayName.Trim(),
            ClientType = clientType,
            ConsentType = ConsentTypes.Implicit
        };
        descriptor.RedirectUris.UnionWith(ClientRules.ToUris(redirects));
        descriptor.PostLogoutRedirectUris.UnionWith(ClientRules.ToUris(postLogout));
        ClientRules.ApplyPermissions(descriptor, grants, scopeNames, request.AllowIntrospection);
        ClientRules.ApplyBackchannelLogoutUri(descriptor, request.BackchannelLogoutUri);
        ClientRules.ApplyApplicationType(descriptor, applicationType);
        ClientRules.ApplySecurityProfile(descriptor, method, string.IsNullOrWhiteSpace(request.JsonWebKeySet) ? null : request.JsonWebKeySet,
            request.RequirePushedAuthorization, request.AccessTokenLifetimeSeconds, request.RequireConsent);

        string? generatedSecret = null;
        if (clientType == ClientKind.Confidential && method == ClientAuthMethod.ClientSecret)
        {
            generatedSecret = request.ClientSecret is null ? NewSecret() : null;
            descriptor.ClientSecret = request.ClientSecret ?? generatedSecret;
        }

        await manager.CreateAsync(descriptor, ct);
        await audit.WriteAsync("client.register", true, descriptor.ClientId,
            $"type={clientType};grants=[{string.Join(',', grants)}];scopes=[{string.Join(',', scopeNames)}]", ct: ct);
        return new ClientSecretResult(descriptor.ClientId, generatedSecret);
    }

    public async Task<Result<ClientDto>> UpdateAsync(string clientId, UpdateClientRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        var application = await manager.FindByClientIdAsync(clientId, ct);
        if (application is null)
        {
            return ResultErrors.NotFound("Client");
        }

        var descriptor = new OpenIddictApplicationDescriptor();
        await manager.PopulateAsync(descriptor, application, ct);

        var grants = ClientRules.Clean(request.GrantTypes);
        var redirects = ClientRules.Clean(request.RedirectUris);
        var postLogout = ClientRules.Clean(request.PostLogoutRedirectUris);
        var scopeNames = ClientRules.Clean(request.Scopes);

        // Omitted keeps the current type; the grants being saved are validated against whichever type applies.
        var applicationType = ClientRules.CleanApplicationType(request.ApplicationType)
            ?? (descriptor.Properties.TryGetValue(ClientProperties.ApplicationType, out var storedType)
                && storedType.ValueKind == JsonValueKind.String ? storedType.GetString() : null);
        var rules = ClientRules.Validate(descriptor.ClientType ?? ClientKind.Confidential, grants, redirects, postLogout, scopeNames, await KnownScopesAsync(ct), applicationType);
        if (rules is not null)
        {
            return rules;
        }
        if (ClientRules.BackchannelUriProblem(request.BackchannelLogoutUri) is { } backchannelProblem)
        {
            return ResultErrors.Validation("The client definition is invalid.", [backchannelProblem]);
        }

        // Security options: omitted values keep what is stored.
        var currentMethod = descriptor.ClientType == ClientKind.Public ? ClientAuthMethod.None
            : descriptor.Properties.TryGetValue(ClientProperties.AuthenticationMethod, out var storedMethod) && storedMethod.ValueKind == JsonValueKind.String
                ? storedMethod.GetString()! : ClientAuthMethod.ClientSecret;
        var requirePar = request.RequirePushedAuthorization ?? descriptor.Requirements.Contains(Requirements.Features.PushedAuthorizationRequests);
        int? lifetime = request.AccessTokenLifetimeSeconds is { } asked
            ? (asked == 0 ? null : asked)
            : CurrentAccessTokenSeconds(descriptor);
        var requireConsent = request.RequireConsent ?? descriptor.ConsentType == ConsentTypes.Explicit;
        var newKeys = string.IsNullOrWhiteSpace(request.JsonWebKeySet) ? null : request.JsonWebKeySet;
        var profileProblems = ClientRules.SecurityProfileProblems(
            descriptor.ClientType ?? ClientKind.Confidential, currentMethod, newKeys, secretSupplied: false, lifetime, requirePar, grants, requireConsent).ToList();
        if (currentMethod == ClientAuthMethod.PrivateKeyJwt && descriptor.JsonWebKeySet is null && newKeys is null)
        {
            profileProblems.Add("A private_key_jwt client must keep a key set.");
        }
        if (profileProblems.Count > 0)
        {
            return ResultErrors.Validation("The client definition is invalid.", profileProblems);
        }

        var permissionsBefore = descriptor.Permissions.ToHashSet(StringComparer.Ordinal);
        descriptor.DisplayName = request.DisplayName.Trim();
        descriptor.RedirectUris.Clear();
        descriptor.RedirectUris.UnionWith(ClientRules.ToUris(redirects));
        descriptor.PostLogoutRedirectUris.Clear();
        descriptor.PostLogoutRedirectUris.UnionWith(ClientRules.ToUris(postLogout));
        ClientRules.ApplyPermissions(descriptor, grants, scopeNames, request.AllowIntrospection);
        ClientRules.ApplyBackchannelLogoutUri(descriptor, request.BackchannelLogoutUri);
        ClientRules.ApplyApplicationType(descriptor, applicationType);
        ClientRules.ApplySecurityProfile(descriptor, currentMethod!, newKeys, requirePar, lifetime, requireConsent);

        await manager.UpdateAsync(application, descriptor, ct);

        // Removing a grant or scope must take effect now: otherwise existing refresh tokens keep minting tokens with
        // the old, wider scopes for days.
        // But a removed SCOPE only concerns the sign-ins that were granted it: other users of the same application (any role) who never
        // held it stay signed in. Removing a grant type or endpoint changes how every session of the application works, so that
        // still ends all of them.
        var removed = permissionsBefore.Except(descriptor.Permissions, StringComparer.Ordinal).ToList();
        var removedScopes = removed
            .Where(p => p.StartsWith(OpenIddictConstants.Permissions.Prefixes.Scope, StringComparison.Ordinal))
            .Select(p => p[OpenIddictConstants.Permissions.Prefixes.Scope.Length..])
            .ToList();
        string? note = null;
        if (removed.Count > removedScopes.Count)
        {
            await sessionRevoker.RevokeClientSessionsAsync(clientId, ct);
            note = "grant or endpoint permissions narrowed; all tokens revoked";
        }
        else if (removedScopes.Count > 0)
        {
            await sessionRevoker.RevokeClientSessionsHoldingScopesAsync(clientId, removedScopes, ct);
            note = $"scopes removed [{string.Join(' ', removedScopes)}]; only sessions holding them revoked";
        }
        await audit.WriteAsync("client.update", true, clientId, note, ct: ct);
        return await queries.GetAsync(clientId, ct);
    }

    public async Task<Result<ClientSecretResult>> RotateSecretAsync(string clientId, CancellationToken ct = default)
    {
        var application = await manager.FindByClientIdAsync(clientId, ct);
        if (application is null)
        {
            return ResultErrors.NotFound("Client");
        }
        if (await manager.HasClientTypeAsync(application, ClientKind.Public, ct))
        {
            return ResultErrors.Validation("Public clients do not have a secret.");
        }
        if ((await manager.GetPropertiesAsync(application, ct)).TryGetValue(ClientProperties.AuthenticationMethod, out var method)
            && method.ValueKind == JsonValueKind.String && method.GetString() == ClientAuthMethod.PrivateKeyJwt)
        {
            return ResultErrors.Validation("This client authenticates with a key pair and has no secret. Replace its key set with an update instead.");
        }

        var descriptor = new OpenIddictApplicationDescriptor();
        await manager.PopulateAsync(descriptor, application, ct);
        var secret = NewSecret();
        descriptor.ClientSecret = secret;
        await manager.UpdateAsync(application, descriptor, ct);

        // A rotation is usually a response to a leak: tokens the service obtained with the old secret die too.
        // (Users' sessions in that app are left alone: redeeming their refresh tokens already needs the new secret.)
        await sessionRevoker.RevokeServiceTokensAsync(clientId, ct);
        await audit.WriteAsync("client.secret.rotate", true, clientId, ct: ct);
        return new ClientSecretResult(clientId, secret);
    }

    public async Task<Result> SetEnabledAsync(string clientId, bool enabled, CancellationToken ct = default)
    {
        var application = await manager.FindByClientIdAsync(clientId, ct);
        if (application is null)
        {
            return ResultErrors.NotFound("Client");
        }

        var descriptor = new OpenIddictApplicationDescriptor();
        await manager.PopulateAsync(descriptor, application, ct);
        if (enabled)
        {
            descriptor.Properties.Remove(ClientRules.DisabledProperty);
        }
        else
        {
            descriptor.Properties[ClientRules.DisabledProperty] = JsonSerializer.SerializeToElement(true);
        }
        await manager.UpdateAsync(application, descriptor, ct);

        if (!enabled)
        {
            await sessionRevoker.RevokeClientSessionsAsync(clientId, ct);
        }
        await audit.WriteAsync(enabled ? "client.enable" : "client.disable", true, clientId, ct: ct);
        return Result.Ok();
    }

    public async Task<Result> DeleteAsync(string clientId, CancellationToken ct = default)
    {
        var application = await manager.FindByClientIdAsync(clientId, ct);
        if (application is null)
        {
            return ResultErrors.NotFound("Client");
        }
        await manager.DeleteAsync(application, ct);
        await audit.WriteAsync("client.delete", true, clientId, ct: ct);
        return Result.Ok();
    }

    internal static int? CurrentAccessTokenSeconds(OpenIddictApplicationDescriptor descriptor) =>
        descriptor.Settings.TryGetValue(Settings.TokenLifetimes.AccessToken, out var value)
        && TimeSpan.TryParse(value, System.Globalization.CultureInfo.InvariantCulture, out var span)
            ? (int)span.TotalSeconds
            : null;

    private async Task<IReadOnlySet<string>> KnownScopesAsync(CancellationToken ct)
    {
        var known = (await scopes.ListAsync(ct)).Select(s => s.Name).ToHashSet(StringComparer.Ordinal);
        known.UnionWith(AppScopes.Standard);
        return known;
    }

    /// <summary>256-bit random secret, URL-safe. Stored hashed by OpenIddict; shown to the admin exactly once.</summary>
    internal static string NewSecret() => Base64Url(RandomNumberGenerator.GetBytes(32));

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
