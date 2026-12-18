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

    /// <summary>
    /// A refresh token may be presented again for this many seconds after it was redeemed (a mobile app that lost the response
    /// and retries). After that, presenting it again is treated as theft: the whole chain is revoked. 0 = never allow reuse.
    /// </summary>
    [Range(0, 300)] public int RefreshTokenReuseLeewaySeconds { get; set; }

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

    /// <summary>
    /// How many 30-second steps either side of "now" an authenticator code is accepted, to tolerate clock drift between the
    /// phone and the server. 1 = about 90 seconds in total. Production refuses more than 2.
    /// </summary>
    [Range(0, 100)] public int TotpWindowSteps { get; set; } = 1;

    [Range(1, 10_000)] public int AuthRateLimitPerMinute { get; set; } = 30;
    [Range(1, 100_000)] public int GlobalRateLimitPerMinute { get; set; } = 600;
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

/// <summary>
/// Optional shared state for running several instances behind a load balancer. Without it every instance counts requests on its
/// own, so the effective rate limit is the configured limit times the number of instances.
/// </summary>
public sealed class RedisOptions
{
    public const string Section = "Redis";

    /// <summary>StackExchange.Redis connection string (host:port,password=...,ssl=true). Empty = per-instance in-memory rate limits.</summary>
    public string? ConnectionString { get; set; }

    /// <summary>Prefix for every key, so several environments can share one Redis.</summary>
    public string KeyPrefix { get; set; } = "identityserver:";
}

/// <summary>Optional export of traces and metrics (OpenTelemetry, OTLP). Nothing is exported unless an endpoint is set.</summary>
public sealed class TelemetryOptions
{
    public const string Section = "Telemetry";

    /// <summary>OTLP endpoint of a collector, for example http://otel-collector:4317. Empty = no export.</summary>
    public string? OtlpEndpoint { get; set; }

    public string ServiceName { get; set; } = "identity-server";
}
