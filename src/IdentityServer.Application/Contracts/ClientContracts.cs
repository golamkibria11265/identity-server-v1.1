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
    string? BackchannelLogoutUri = null);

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
}

/// <summary>The plain-text secret is returned exactly once and is never retrievable again.</summary>
public sealed record ClientSecretResult(string ClientId, string? ClientSecret);
