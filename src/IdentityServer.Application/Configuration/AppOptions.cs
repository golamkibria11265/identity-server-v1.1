using System.ComponentModel.DataAnnotations;

namespace IdentityServer.Application.Configuration;

/// <summary>Token server / OpenIddict configuration. Secrets MUST come from environment, a vault or user-secrets.</summary>
public sealed class TokenServerOptions
{
    public const string Section = "TokenServer";

    /// <summary>Public issuer URL (https://identity.example.com/). Recommended behind a proxy.</summary>
    public string? Issuer { get; set; }

    /// <summary>Path to the PFX used to sign tokens. Relative paths resolve against the content root.</summary>
    public string? SigningCertificatePath { get; set; }
    public string? SigningCertificatePassword { get; set; }

    /// <summary>
    /// Outside Development, a signing certificate is required unless this is true. With it, tokens are signed with a key held in
    /// memory: every restart invalidates all issued access and ID tokens, and several instances cannot validate each other's tokens.
    /// Acceptable for a single instance while a certificate is not available; a warning is logged on every start.
    /// </summary>
    public bool AllowEphemeralSigningKey { get; set; }

    /// <summary>Base64 256-bit key protecting refresh tokens, auth codes and identity tokens.</summary>
    public string? EncryptionKey { get; set; }

    [Range(1, 60)] public int AccessTokenMinutes { get; set; } = 10;
    [Range(1, 60)] public int IdentityTokenMinutes { get; set; } = 10;
    [Range(1, 30)] public int RefreshTokenDays { get; set; } = 7;
    [Range(1, 15)] public int AuthorizationCodeMinutes { get; set; } = 5;

    /// <summary>Only for local development / automated tests (never behind the public internet).</summary>
    public bool AllowInsecureTransport { get; set; }
}

public sealed class SecurityOptions
{
    public const string Section = "Security";

    public string[] AllowedOrigins { get; set; } = [];
    public string[] KnownProxies { get; set; } = [];
    public string[] KnownNetworks { get; set; } = [];
    public bool RequireHttps { get; set; } = true;
    public bool EnableSwagger { get; set; }

    [Range(8, 128)] public int PasswordMinLength { get; set; } = 12;
    [Range(1, 20)] public int MaxFailedAccessAttempts { get; set; } = 5;
    [Range(1, 1440)] public int LockoutMinutes { get; set; } = 30; // PCI-DSS 8.3.4: at least 30 minutes

    /// <summary>
    /// Sign-in session (admin panel and SSO) ends after this many idle minutes. PCI-DSS 8.2.8: at most 15.
    /// Activity renews it, so an active session continues; the effective idle limit is between half of this value and this value.
    /// </summary>
    [Range(1, 1440)] public int SessionIdleMinutes { get; set; } = 15;

    /// <summary>
    /// Administrators and the super administrator must sign in with a second factor (authenticator app, TOTP).
    /// PCI-DSS 8.4.2 / Bangladesh Bank ICT guideline: MFA for administrative access. Production refuses false.
    /// </summary>
    public bool RequireAdminMfa { get; set; } = true;

    [Range(1, 10_000)] public int AuthRateLimitPerMinute { get; set; } = 30;
    [Range(1, 100_000)] public int GlobalRateLimitPerMinute { get; set; } = 600;
}

/// <summary>RFC 7591 dynamic client registration (/connect/register), e.g. for MCP clients such as Claude. Off by default.</summary>
public sealed class RegistrationOptions
{
    public const string Section = "Registration";

    public bool Enabled { get; set; }

    /// <summary>
    /// Optional RFC 7591 "initial access token". When set, callers must send it as a bearer token, so only parties you gave it
    /// to can register. When empty, registration is open (still public clients only, allow-listed scopes, rate limited, audited).
    /// </summary>
    public string? InitialAccessToken { get; set; }

    /// <summary>Scopes a dynamically registered client may hold. Empty = openid, profile, email, offline_access.</summary>
    public string[] AllowedScopes { get; set; } = [];
}

public sealed class DatabaseOptions
{
    public const string Section = "Database";

    /// <summary>Apply EF migrations at startup. Keep false in production; run migrations from the pipeline.</summary>
    public bool MigrateOnStartup { get; set; }
    public bool SeedOnStartup { get; set; } = true;
}

public sealed class BootstrapSuperAdminOptions
{
    public const string Section = "BootstrapSuperAdmin";

    public string? Email { get; set; }
    public string? Name { get; set; }
    public string? Mobile { get; set; }
    /// <summary>First start only: fill in appsettings.{Environment}.json, then delete the whole BootstrapSuperAdmin section.</summary>
    public string? Password { get; set; }
}

public sealed class SeedOptions
{
    public const string Section = "Seed";

    public List<SeedScope> Scopes { get; set; } = [];
}

public sealed class SeedScope
{
    public string Name { get; set; } = string.Empty;
    public string? DisplayName { get; set; }
    public List<string> Resources { get; set; } = [];
}
