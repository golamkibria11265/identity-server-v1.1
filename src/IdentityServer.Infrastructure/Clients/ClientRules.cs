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
        IReadOnlySet<string> knownScopes)
    {
        var problems = new List<string>();
        var isPublic = clientType == ClientKind.Public;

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
            descriptor.Permissions.Add(Permissions.Endpoints.Logout);
            descriptor.Permissions.Add(Permissions.ResponseTypes.Code);
        }
        if (grants.Contains(AppGrantTypes.DeviceCode))
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Device);
        }
        foreach (var scope in scopes)
        {
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + scope);
        }
    }

    public static HashSet<Uri> ToUris(IEnumerable<string> values) =>
        values.Where(v => !string.IsNullOrWhiteSpace(v)).Select(v => new Uri(v.Trim(), UriKind.Absolute)).ToHashSet();

    public static List<string> Clean(IEnumerable<string> values) =>
        values.Select(v => v?.Trim() ?? string.Empty).Where(v => v.Length > 0).Distinct(StringComparer.Ordinal).ToList();
}
