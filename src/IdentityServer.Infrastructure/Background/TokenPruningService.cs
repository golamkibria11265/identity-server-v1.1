using IdentityServer.Infrastructure.Persistence;

namespace IdentityServer.Infrastructure.Background;

/// <summary>
/// Removes expired/redeemed tokens and orphaned authorizations. Without this the OpenIddict tables
/// grow without bound under load (every token request persists a row). Runs often and in small batches (see
/// <see cref="TokenPruner"/>) so no single pass holds locks for long, and only one instance prunes at a time.
/// </summary>
internal sealed class TokenPruningService(
    IServiceScopeFactory scopeFactory,
    TimeProvider clock,
    ILogger<TokenPruningService> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan Retention = TimeSpan.FromDays(14);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval);
        do
        {
            try
            {
                await using var scope = scopeFactory.CreateAsyncScope();
                var now = clock.GetUtcNow();
                var result = await TokenPruner.PruneAsync(
                    scope.ServiceProvider.GetRequiredService<DotNetContext>(), now - Retention, now, TokenPruner.DefaultBatchSize, stoppingToken);
                if (result.Skipped)
                {
                    logger.LogDebug("Token pruning skipped: another instance is pruning");
                }
                else
                {
                    logger.LogInformation("Token pruning removed {Tokens} tokens and {Authorizations} authorizations (older than {Retention} days)",
                        result.Tokens, result.Authorizations, Retention.TotalDays);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Token pruning failed; will retry at the next interval");
            }
        }
        while (await WaitAsync(timer, stoppingToken));
    }

    private static async Task<bool> WaitAsync(PeriodicTimer timer, CancellationToken ct)
    {
        try { return await timer.WaitForNextTickAsync(ct); }
        catch (OperationCanceledException) { return false; }
    }
}
