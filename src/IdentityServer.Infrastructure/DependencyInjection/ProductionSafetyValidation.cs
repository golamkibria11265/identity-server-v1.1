using IdentityServer.Application.Common;
using IdentityServer.Application.Configuration;
using Microsoft.Extensions.Options;

namespace IdentityServer.Infrastructure.DependencyInjection;

/// <summary>
/// Outside Development/Testing a single wrong setting must stop the server at startup instead of quietly weakening it
/// (tokens over plain HTTP, issuer taken from the Host header, public API docs, PCI-DSS lockout/password minimums).
/// </summary>
internal sealed class ProductionSafetyValidation(IHostEnvironment env, IConfiguration configuration)
    : IValidateOptions<TokenServerOptions>, IValidateOptions<SecurityOptions>
{
    public ValidateOptionsResult Validate(string? name, TokenServerOptions options)
    {
        if (!env.IsStrict())
        {
            return ValidateOptionsResult.Success;
        }
        var problems = new List<string>();
        if (options.AllowInsecureTransport)
        {
            problems.Add("TokenServer:AllowInsecureTransport must be false outside Development.");
        }
        if (!Uri.TryCreate(options.Issuer, UriKind.Absolute, out var issuer) || issuer.Scheme != Uri.UriSchemeHttps)
        {
            problems.Add("TokenServer:Issuer must be set to the public https URL (otherwise it is taken from the request's Host header).");
        }
        return Result(problems);
    }

    public ValidateOptionsResult Validate(string? name, SecurityOptions options)
    {
        if (!env.IsStrict())
        {
            return ValidateOptionsResult.Success;
        }
        var problems = new List<string>();
        if (!options.RequireHttps)
        {
            problems.Add("Security:RequireHttps must be true outside Development.");
        }
        if (options.EnableSwagger && env.IsProduction())
        {
            problems.Add("Security:EnableSwagger must be false in Production.");
        }
        // PCI-DSS v4: 8.3.6 (12+ characters), 8.3.4 (lock after at most 10 attempts, for at least 30 minutes).
        if (options.PasswordMinLength < 12)
        {
            problems.Add("Security:PasswordMinLength must be at least 12 (PCI-DSS 8.3.6).");
        }
        if (options.MaxFailedAccessAttempts > 10)
        {
            problems.Add("Security:MaxFailedAccessAttempts must be at most 10 (PCI-DSS 8.3.4).");
        }
        if (options.LockoutMinutes < 30)
        {
            problems.Add("Security:LockoutMinutes must be at least 30 (PCI-DSS 8.3.4).");
        }
        if (!options.RequireAdminMfa)
        {
            problems.Add("Security:RequireAdminMfa must be true outside Development (PCI-DSS 8.4.2: MFA for administrative access).");
        }
        if (options.TotpWindowSteps > 2)
        {
            problems.Add("Security:TotpWindowSteps must be at most 2: a wider window gives an attacker more valid codes to guess.");
        }
        if (options.SessionIdleMinutes > 15)
        {
            problems.Add("Security:SessionIdleMinutes must be at most 15 (PCI-DSS 8.2.8: re-authenticate after 15 minutes idle).");
        }
        if (options.AuthRateLimitPerMinute > 300)
        {
            problems.Add("Security:AuthRateLimitPerMinute above 300 makes brute-force throttling meaningless.");
        }
        var allowedHosts = configuration["AllowedHosts"];
        if (string.IsNullOrWhiteSpace(allowedHosts) || allowedHosts.Trim() == "*")
        {
            problems.Add("AllowedHosts must list the real host name(s) outside Development, not '*'.");
        }
        else if (Placeholders.Contains(allowedHosts))
        {
            problems.Add("AllowedHosts still contains a template placeholder such as [IDENTITY_HOSTNAME]: use the real host name, for example identity.example.com.");
        }
        if (Placeholders.Contains(configuration["ConnectionStrings:DefaultConnection"]))
        {
            problems.Add("ConnectionStrings:DefaultConnection still contains a template placeholder such as [DB_APP_PASSWORD]: use the real database login.");
        }
        if (new[] { "Name", "Email", "Mobile", "Password" }.Any(key => Placeholders.Contains(configuration[$"BootstrapSuperAdmin:{key}"])))
        {
            problems.Add("BootstrapSuperAdmin still contains template placeholders: fill them in for the first start, then remove the whole section.");
        }
        return Result(problems);
    }

    private static ValidateOptionsResult Result(List<string> problems) =>
        problems.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(problems);
}
