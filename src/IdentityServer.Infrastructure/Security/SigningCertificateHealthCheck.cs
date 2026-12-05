using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace IdentityServer.Infrastructure.Security;

public sealed record SigningCertificateInfo(DateTime NotAfterUtc);

/// <summary>Turns a silent outage (all tokens unverifiable after expiry) into an early alert.</summary>
public sealed class SigningCertificateHealthCheck(IServiceProvider services, TimeProvider clock) : IHealthCheck
{
    private static readonly TimeSpan WarnWindow = TimeSpan.FromDays(30);

    public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        var info = services.GetService<SigningCertificateInfo>();
        if (info is null)
        {
            return Task.FromResult(HealthCheckResult.Healthy("No signing certificate configured: using an in-memory signing key."));
        }

        var remaining = info.NotAfterUtc - clock.GetUtcNow().UtcDateTime;
        return Task.FromResult(remaining switch
        {
            { TotalSeconds: <= 0 } => HealthCheckResult.Unhealthy("Signing certificate has expired."),
            var r when r < WarnWindow => HealthCheckResult.Degraded($"Signing certificate expires in {(int)r.TotalDays} days."),
            _ => HealthCheckResult.Healthy()
        });
    }
}
