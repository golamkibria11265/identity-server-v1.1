using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Infrastructure.Clients;

/// <summary>Pure business rules for OAuth client definitions (no I/O, trivially unit-testable).</summary>
internal static class ClientRules
{
    public const string DisabledProperty = "disabled";
    private static readonly string[] ForbiddenSchemes = ["javascript", "data", "file", "vbscript"];

    public static Error? Validate(
        string clientType,
        IReadOnlyCollection<string> grantTypes,
        IReadOnlyCollection<string> redirectUris,
        IReadOnlyCollection<string> postLogoutRedirectUris,
        IReadOnlyCollection<string> scopes,
        IReadOnlySet<string> knownScopes,
        string? applicationType = null)
    {
        var problems = new List<string>();
        var isPublic = clientType == ClientKind.Public;
        problems.AddRange(ApplicationTypeProblems(applicationType, clientType, grantTypes));

        if (clientType is not (ClientKind.Confidential or ClientKind.Public))
        {
            problems.Add("ClientType must be 'confidential' or 'public'.");
        }
        if (grantTypes.Count == 0)
        {
            problems.Add("At least one grant type is required.");
        }
        foreach (var grant in grantTypes.Where(g => !AppGrantTypes.All.Contains(g)))
        {
            problems.Add($"Unsupported grant type '{grant}'.");
        }
        if (isPublic && grantTypes.Contains(AppGrantTypes.ClientCredentials))
        {
            problems.Add("Public clients cannot use the client_credentials grant.");
        }
        if (isPublic && scopes.Contains(AppScopes.IdentityManage))
        {
            problems.Add($"Only confidential clients may be granted the '{AppScopes.IdentityManage}' scope.");
        }

        var usesCode = grantTypes.Contains(AppGrantTypes.AuthorizationCode);
        if (usesCode && redirectUris.Count == 0)
        {
            problems.Add("The authorization_code grant requires at least one redirect URI.");
        }
        if (grantTypes.Contains(AppGrantTypes.RefreshToken) && !scopes.Contains("offline_access"))
        {
            problems.Add("The refresh_token grant requires the 'offline_access' scope.");
        }

        foreach (var uri in redirectUris.Concat(postLogoutRedirectUris))
        {
            if (UriProblem(uri) is { } problem)
            {
                problems.Add(problem);
            }
        }
        foreach (var scope in scopes.Where(s => !knownScopes.Contains(s)))
        {
            problems.Add($"Scope '{scope}' does not exist.");
        }

        return problems.Count == 0 ? null : ResultErrors.Validation("The client definition is invalid.", problems);
    }

    /// <summary>
    /// An application type may only be combined with the client type and grants that are safe for that kind of application:
    /// apps that cannot keep a secret (spa, mobile) are public clients; web apps and services are confidential; every
    /// user-facing type uses authorization code (+PKCE); a service has no user, so it never uses interactive grants.
    /// </summary>
    public static IEnumerable<string> ApplicationTypeProblems(string? applicationType, string clientType, IReadOnlyCollection<string> grantTypes)
    {
        if (applicationType is null)
        {
            yield break;
        }
        if (!ApplicationType.All.Contains(applicationType))
        {
            yield return $"ApplicationType must be one of: {string.Join(", ", ApplicationType.All)}.";
            yield break;
        }

        var usesCode = grantTypes.Contains(AppGrantTypes.AuthorizationCode);
        switch (applicationType)
        {
            case ApplicationType.Web or ApplicationType.Service when clientType != ClientKind.Confidential:
                yield return $"A '{applicationType}' application must be a confidential client.";
                break;
            case ApplicationType.Spa or ApplicationType.Mobile when clientType != ClientKind.Public:
                yield return $"A '{applicationType}' application cannot keep a secret, so it must be a public client (PKCE).";
                break;
        }
        if (applicationType is ApplicationType.Web or ApplicationType.Spa or ApplicationType.Mobile or ApplicationType.Mcp && !usesCode)
        {
            yield return $"A '{applicationType}' application requires the authorization_code grant.";
        }
        if (applicationType == ApplicationType.Service
            && grantTypes.Any(g => g is AppGrantTypes.AuthorizationCode or AppGrantTypes.DeviceCode or AppGrantTypes.RefreshToken))
        {
            yield return "A 'service' application has no user: it may only use the client_credentials grant.";
        }
        if (applicationType == ApplicationType.Device && !grantTypes.Contains(AppGrantTypes.DeviceCode))
        {
            yield return "A 'device' application requires the device_code grant.";
        }
    }

    /// <summary>Stores or clears the application type in the application's properties.</summary>
    public static void ApplyApplicationType(OpenIddictApplicationDescriptor descriptor, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            descriptor.Properties.Remove(ClientProperties.ApplicationType);
        }
        else
        {
            descriptor.Properties[ClientProperties.ApplicationType] = System.Text.Json.JsonSerializer.SerializeToElement(value);
        }
    }

    /// <summary>Normalizes user input: trimmed, lower-case, empty = no type.</summary>
    public static string? CleanApplicationType(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim().ToLowerInvariant();

    /// <summary>A back-channel logout URI is called server-to-server: https only (http on loopback), no custom schemes.</summary>
    public static string? BackchannelUriProblem(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        if (UriProblem(value.Trim()) is { } problem)
        {
            return problem;
        }
        var uri = new Uri(value.Trim(), UriKind.Absolute);
        return uri.Scheme is "https" or "http" ? null : $"'{value}' must be an https URL to receive back-channel logout notifications.";
    }

    /// <summary>Stores or clears the back-channel logout URI in the application's properties.</summary>
    public static void ApplyBackchannelLogoutUri(OpenIddictApplicationDescriptor descriptor, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            descriptor.Properties.Remove(ClientProperties.BackchannelLogoutUri);
        }
        else
        {
            descriptor.Properties[ClientProperties.BackchannelLogoutUri] = System.Text.Json.JsonSerializer.SerializeToElement(value.Trim());
        }
    }

    public static string? UriProblem(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            return $"'{value}' is not an absolute URI.";
        }
        if (value.Contains('*') || !string.IsNullOrEmpty(uri.Fragment))
        {
            return $"'{value}' must not contain wildcards or fragments.";
        }
        if (ForbiddenSchemes.Contains(uri.Scheme, StringComparer.OrdinalIgnoreCase))
        {
            return $"'{value}' uses a forbidden scheme.";
        }
        if (uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback)
        {
            return $"'{value}' must use https (http is allowed only for localhost).";
        }
        return null;
    }

    public static void ApplyPermissions(OpenIddictApplicationDescriptor descriptor, IEnumerable<string> grantTypes, IEnumerable<string> scopes, bool allowIntrospection)
    {
        var grants = grantTypes.ToList();
        descriptor.Permissions.Clear();
        descriptor.Permissions.Add(Permissions.Endpoints.Token);
        descriptor.Permissions.Add(Permissions.Endpoints.Revocation);

        if (allowIntrospection && descriptor.ClientType == ClientKind.Confidential)
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Introspection);
        }
        foreach (var grant in grants)
        {
            descriptor.Permissions.Add(Permissions.Prefixes.GrantType + grant);
        }
        if (grants.Contains(AppGrantTypes.AuthorizationCode))
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Authorization);
            descriptor.Permissions.Add(Permissions.Endpoints.EndSession);
            descriptor.Permissions.Add(Permissions.Endpoints.PushedAuthorization); // allowed for every code client; REQUIRED only where a requirement says so
            descriptor.Permissions.Add(Permissions.ResponseTypes.Code);
        }
        if (grants.Contains(AppGrantTypes.DeviceCode))
        {
            descriptor.Permissions.Add(Permissions.Endpoints.DeviceAuthorization);
        }
        foreach (var scope in scopes)
        {
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + scope);
        }
    }

    public const int MinAccessTokenSeconds = 60;
    public const int MaxAccessTokenSeconds = 86_400;
    private const int MaxKeySetLength = 20_000;
    private const int MaxKeys = 10;
    private const int MinRsaBits = 2048;

    /// <summary>Problems with the per-client security options (client authentication, PAR, token lifetime).</summary>
    public static IEnumerable<string> SecurityProfileProblems(
        string clientType, string? authenticationMethod, string? jsonWebKeySet, bool secretSupplied,
        int? accessTokenSeconds, bool requirePar, IReadOnlyCollection<string> grantTypes, bool requireConsent = false)
    {
        var isPublic = clientType == ClientKind.Public;
        var method = string.IsNullOrWhiteSpace(authenticationMethod) ? null : authenticationMethod.Trim().ToLowerInvariant();

        if (isPublic)
        {
            if (method is not null and not ClientAuthMethod.None)
            {
                yield return "A public client cannot authenticate: it has no secret and no keys (PKCE protects its code).";
            }
            if (!string.IsNullOrWhiteSpace(jsonWebKeySet))
            {
                yield return "A public client cannot have a key set.";
            }
        }
        else
        {
            if (method is not null && !ClientAuthMethod.Confidential.Contains(method))
            {
                yield return $"AuthenticationMethod must be one of: {string.Join(", ", ClientAuthMethod.Confidential)}.";
            }
            if (method == ClientAuthMethod.PrivateKeyJwt)
            {
                if (string.IsNullOrWhiteSpace(jsonWebKeySet))
                {
                    yield return "private_key_jwt requires JsonWebKeySet (the public keys the client signs with).";
                }
                if (secretSupplied)
                {
                    yield return "A private_key_jwt client has no shared secret: do not supply ClientSecret.";
                }
            }
            if (!string.IsNullOrWhiteSpace(jsonWebKeySet) && JsonWebKeySetProblem(jsonWebKeySet) is { } keyProblem)
            {
                yield return keyProblem;
            }
        }

        if (accessTokenSeconds is { } seconds && (seconds < MinAccessTokenSeconds || seconds > MaxAccessTokenSeconds))
        {
            yield return $"AccessTokenLifetimeSeconds must be between {MinAccessTokenSeconds} and {MaxAccessTokenSeconds}.";
        }
        if (requirePar && !grantTypes.Contains(AppGrantTypes.AuthorizationCode))
        {
            yield return "Pushed authorization requests only apply to the authorization_code grant.";
        }
        if (requireConsent && !grantTypes.Contains(AppGrantTypes.AuthorizationCode))
        {
            yield return "Consent only applies to the authorization_code grant (a user must be present to approve).";
        }
    }

    /// <summary>
    /// A client key set must hold only PUBLIC, asymmetric, signing-capable keys with an id (so keys can be rotated): a leaked
    /// private key or a shared (symmetric) key would let anyone impersonate the client.
    /// </summary>
    public static string? JsonWebKeySetProblem(string json)
    {
        if (json.Length > MaxKeySetLength)
        {
            return "JsonWebKeySet is too large.";
        }
        Microsoft.IdentityModel.Tokens.JsonWebKeySet set;
        try
        {
            set = new Microsoft.IdentityModel.Tokens.JsonWebKeySet(json);
        }
        catch (Exception)
        {
            return "JsonWebKeySet is not a valid JWK Set (JSON with a \"keys\" array).";
        }
        if (set.Keys.Count is 0 or > MaxKeys)
        {
            return $"JsonWebKeySet must contain between 1 and {MaxKeys} keys.";
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var key in set.Keys)
        {
            if (string.IsNullOrWhiteSpace(key.Kid) || !ids.Add(key.Kid))
            {
                return "Every key needs a unique \"kid\".";
            }
            if (key.Use is not (null or "sig"))
            {
                return $"Key '{key.Kid}' must be a signing key (use \"sig\" or no use).";
            }
            switch (key.Kty)
            {
                case "RSA":
                    if (!string.IsNullOrEmpty(key.D) || !string.IsNullOrEmpty(key.P) || !string.IsNullOrEmpty(key.Q)
                        || !string.IsNullOrEmpty(key.DP) || !string.IsNullOrEmpty(key.DQ) || !string.IsNullOrEmpty(key.QI))
                    {
                        return $"Key '{key.Kid}' contains private key material. Register public keys only.";
                    }
                    if (string.IsNullOrEmpty(key.N) || string.IsNullOrEmpty(key.E))
                    {
                        return $"Key '{key.Kid}' is not a valid RSA public key.";
                    }
                    try
                    {
                        if (Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(key.N).Length * 8 < MinRsaBits)
                        {
                            return $"RSA key '{key.Kid}' must be at least {MinRsaBits} bits.";
                        }
                    }
                    catch (FormatException)
                    {
                        return $"Key '{key.Kid}' is not a valid RSA public key.";
                    }
                    break;
                case "EC":
                    if (!string.IsNullOrEmpty(key.D))
                    {
                        return $"Key '{key.Kid}' contains private key material. Register public keys only.";
                    }
                    if (key.Crv is not ("P-256" or "P-384" or "P-521") || string.IsNullOrEmpty(key.X) || string.IsNullOrEmpty(key.Y))
                    {
                        return $"Key '{key.Kid}' must be an EC public key on P-256, P-384 or P-521.";
                    }
                    break;
                default:
                    return $"Key '{key.Kid}' has unsupported type '{key.Kty}': use RSA or EC (shared symmetric keys are not accepted).";
            }
        }
        return null;
    }

    /// <summary>Stores the per-client security options on the descriptor (everything but the permissions).</summary>
    public static void ApplySecurityProfile(
        OpenIddictApplicationDescriptor descriptor, string authenticationMethod, string? jsonWebKeySet, bool requirePar, int? accessTokenSeconds, bool requireConsent = false)
    {
        descriptor.ConsentType = requireConsent ? ConsentTypes.Explicit : ConsentTypes.Implicit;

        descriptor.Requirements.Remove(Requirements.Features.PushedAuthorizationRequests);
        if (requirePar)
        {
            descriptor.Requirements.Add(Requirements.Features.PushedAuthorizationRequests);
        }

        descriptor.Settings.Remove(Settings.TokenLifetimes.AccessToken);
        if (accessTokenSeconds is > 0)
        {
            descriptor.Settings[Settings.TokenLifetimes.AccessToken] =
                TimeSpan.FromSeconds(accessTokenSeconds.Value).ToString("c", System.Globalization.CultureInfo.InvariantCulture);
        }

        if (jsonWebKeySet is not null)
        {
            descriptor.JsonWebKeySet = new Microsoft.IdentityModel.Tokens.JsonWebKeySet(jsonWebKeySet);
        }

        if (authenticationMethod == ClientAuthMethod.ClientSecret || authenticationMethod == ClientAuthMethod.None)
        {
            descriptor.Properties.Remove(ClientProperties.AuthenticationMethod);
        }
        else
        {
            descriptor.Properties[ClientProperties.AuthenticationMethod] = System.Text.Json.JsonSerializer.SerializeToElement(authenticationMethod);
        }
    }

    public static HashSet<Uri> ToUris(IEnumerable<string> values) =>
        values.Where(v => !string.IsNullOrWhiteSpace(v)).Select(v => new Uri(v.Trim(), UriKind.Absolute)).ToHashSet();

    public static List<string> Clean(IEnumerable<string> values) =>
        values.Select(v => v?.Trim() ?? string.Empty).Where(v => v.Length > 0).Distinct(StringComparer.Ordinal).ToList();
}
