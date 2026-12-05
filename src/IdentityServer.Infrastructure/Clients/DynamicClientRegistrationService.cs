using System.Security.Cryptography;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Configuration;
using IdentityServer.Application.Contracts;
using Microsoft.Extensions.Options;

namespace IdentityServer.Infrastructure.Clients;

/// <summary>
/// RFC 7591 registration with a deliberately narrow policy: public clients only (PKCE, no secret), authorization_code
/// (+ refresh_token), allow-listed scopes, and the same redirect-URI rules as admin-registered clients. Clients get a
/// "dcr-" id so administrators can tell them apart, and every registration is audited.
/// </summary>
internal sealed class DynamicClientRegistrationService(
    IClientCommandService clients,
    IAuditWriter audit,
    IOptions<RegistrationOptions> options,
    TimeProvider clock) : IDynamicClientRegistration
{
    private static readonly string[] DefaultScopes = ["openid", "profile", "email", "offline_access"];
    private static readonly string[] AllowedGrants = [AppGrantTypes.AuthorizationCode, AppGrantTypes.RefreshToken];
    private const string DefaultName = "Dynamically registered client";

    public async Task<Result<DynamicClientRegistration>> RegisterAsync(DynamicClientRegistrationRequest request, CancellationToken ct = default)
    {
        var allowedScopes = options.Value.AllowedScopes is { Length: > 0 } configured ? configured : DefaultScopes;

        if (request.TokenEndpointAuthMethod is not (null or "none"))
        {
            return Metadata("Only public clients can register dynamically: use token_endpoint_auth_method \"none\" with PKCE.");
        }

        var grants = request.GrantTypes is { Count: > 0 } g ? ClientRules.Clean(g) : [AppGrantTypes.AuthorizationCode];
        if (grants.Except(AllowedGrants).Any() || !grants.Contains(AppGrantTypes.AuthorizationCode))
        {
            return Metadata("Dynamic clients use the authorization_code grant, optionally with refresh_token.");
        }
        if (request.ResponseTypes is { Count: > 0 } responseTypes && responseTypes.Any(t => t != "code"))
        {
            return Metadata("Only the \"code\" response type is supported.");
        }

        var redirects = ClientRules.Clean(request.RedirectUris ?? []);
        if (redirects.Count == 0)
        {
            return Error(RegistrationErrors.InvalidRedirectUri, "At least one redirect_uri is required.");
        }
        foreach (var uri in redirects)
        {
            if (ClientRules.UriProblem(uri) is { } problem)
            {
                return Error(RegistrationErrors.InvalidRedirectUri, problem);
            }
        }

        var scopes = string.IsNullOrWhiteSpace(request.Scope)
            ? allowedScopes.Where(s => s != "offline_access" || grants.Contains(AppGrantTypes.RefreshToken)).ToList()
            : request.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal).ToList();
        if (scopes.Except(allowedScopes, StringComparer.Ordinal).ToList() is { Count: > 0 } denied)
        {
            return Metadata($"These scopes cannot be registered dynamically: {string.Join(' ', denied)}.");
        }
        if (grants.Contains(AppGrantTypes.RefreshToken) && !scopes.Contains("offline_access"))
        {
            if (!allowedScopes.Contains("offline_access"))
            {
                return Metadata("refresh_token needs the offline_access scope, which dynamic clients may not hold here.");
            }
            scopes.Add("offline_access");
        }

        var name = request.ClientName?.Trim() is { Length: >= 2 } given ? given[..Math.Min(given.Length, 100)] : DefaultName;
        var clientId = "dcr-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();

        var created = await clients.RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId,
            DisplayName = name,
            ClientType = ClientKind.Public,
            RedirectUris = redirects,
            GrantTypes = grants,
            Scopes = scopes
        }, ct);
        if (!created.Succeeded)
        {
            await audit.WriteAsync("client.register.dynamic", false, clientId, created.Error!.Message, actorOverride: "dynamic-registration", ct: ct);
            return Metadata(created.Error.Details is { Count: > 0 } d ? string.Join(" ", d) : created.Error.Message);
        }

        var hosts = string.Join(",", redirects.Select(u => new Uri(u).Host).Distinct());
        await audit.WriteAsync("client.register.dynamic", true, clientId, $"name={name}; redirect hosts={hosts}; scopes={string.Join(' ', scopes)}",
            actorOverride: "dynamic-registration", ct: ct);

        return new DynamicClientRegistration(clientId, clock.GetUtcNow().ToUnixTimeSeconds(), name, redirects, grants, ["code"], "none", string.Join(' ', scopes));
    }

    private static Error Metadata(string description) => Error(RegistrationErrors.InvalidClientMetadata, description);

    private static Error Error(string code, string description) => new(ErrorKind.Validation, code, description);
}
