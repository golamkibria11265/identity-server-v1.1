using System.ComponentModel.DataAnnotations;

namespace IdentityServer.Application.Contracts;

public static class ClientKind
{
    public const string Confidential = "confidential";
    public const string Public = "public";
}

/// <summary>Custom settings stored in the OpenIddict application's properties.</summary>
public static class ClientProperties
{
    /// <summary>OIDC Back-Channel Logout 1.0 "backchannel_logout_uri": where the server POSTs a logout token on sign-out.</summary>
    public const string BackchannelLogoutUri = "backchannel_logout_uri";

    /// <summary>What kind of application this is (see <see cref="ApplicationType"/>); absent on clients created before it existed.</summary>
    public const string ApplicationType = "application_type";
}

/// <summary>
/// The kind of application a client represents. It does not change the OAuth protocol; it constrains the combination of
/// client type and grant types to what is safe for that kind of application (RFC 9700, RFC 8252, OAuth 2.1).
/// </summary>
public static class ApplicationType
{
    /// <summary>Server-rendered web application: confidential client, authorization code + PKCE.</summary>
    public const string Web = "web";
    /// <summary>Browser single-page application: public client, authorization code + PKCE.</summary>
    public const string Spa = "spa";
    /// <summary>Native mobile/desktop app (RFC 8252): public client, authorization code + PKCE.</summary>
    public const string Mobile = "mobile";
    /// <summary>MCP server or connector: acts for a signed-in user through authorization code + PKCE.</summary>
    public const string Mcp = "mcp";
    /// <summary>AI or automation agent: acts for a user (authorization code) and/or on its own (client credentials).</summary>
    public const string Agent = "agent";
    /// <summary>Backend service with no user: confidential client, client credentials only.</summary>
    public const string Service = "service";
    /// <summary>Input-constrained device (RFC 8628): device authorization grant.</summary>
    public const string Device = "device";

    public static readonly string[] All = [Web, Spa, Mobile, Mcp, Agent, Service, Device];

    /// <summary>
    /// Scopes every application of this type is created with: just enough to connect, never any tool or data access.
    /// An MCP application gets <c>openid</c> and <c>mcp:connect</c> so a connector can sign in and list tools; the tool scopes
    /// are allowed later by an administrator.
    /// </summary>
    public static IReadOnlyList<string> BaselineScopes(string? applicationType) =>
        applicationType == Mcp ? ["openid", Common.AppScopes.McpConnect] : [];
}

public sealed record ClientDto(
    string ClientId,
    string DisplayName,
    string ClientType,
    bool Enabled,
    bool AllowIntrospection,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> GrantTypes,
    IReadOnlyList<string> Scopes,
    string? BackchannelLogoutUri = null,
    string? ApplicationType = null);

public sealed class RegisterClientRequest
{
    // Not all digits: user ids are numbers, and a client id must never be mistakable for one.
    [Required, RegularExpression(@"^(?![0-9]+$)[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$", ErrorMessage = "ClientId must be 3-100 chars: letters, digits, '.', '_', ':', '-', and not only digits.")]
    public string ClientId { get; set; } = string.Empty;

    [Required, StringLength(150, MinimumLength = 2)]
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>confidential (server-side apps/services) or public (SPA/mobile; PKCE only, no secret).</summary>
    [Required] public string ClientType { get; set; } = Contracts.ClientKind.Confidential;

    /// <summary>Optional. When omitted for confidential clients a strong secret is generated and returned once.</summary>
    [StringLength(256, MinimumLength = 16)] public string? ClientSecret { get; set; }

    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
    public List<string> GrantTypes { get; set; } = [];
    public List<string> Scopes { get; set; } = [];

    /// <summary>Resource servers that validate opaque/reference tokens may call /introspect.</summary>
    public bool AllowIntrospection { get; set; }

    /// <summary>Optional OIDC back-channel logout endpoint of the application (https; http only on localhost).</summary>
    public string? BackchannelLogoutUri { get; set; }

    /// <summary>Optional kind of application (web, spa, mobile, mcp, agent, service, device). Omitted = untyped.</summary>
    public string? ApplicationType { get; set; }
}

public sealed class UpdateClientRequest
{
    [Required, StringLength(150, MinimumLength = 2)]
    public string DisplayName { get; set; } = string.Empty;
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
    public List<string> GrantTypes { get; set; } = [];
    public List<string> Scopes { get; set; } = [];
    public bool AllowIntrospection { get; set; }
    public string? BackchannelLogoutUri { get; set; }

    /// <summary>Omitted = keep the current application type; a value changes it.</summary>
    public string? ApplicationType { get; set; }
}

/// <summary>The plain-text secret is returned exactly once and is never retrievable again.</summary>
public sealed record ClientSecretResult(string ClientId, string? ClientSecret);
