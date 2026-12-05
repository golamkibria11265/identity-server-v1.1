using Microsoft.Extensions.Caching.Memory;

namespace IdentityServer.Infrastructure.Identity;

/// <summary>
/// At most one reset message per identifier per minute and five per hour, whatever IP the requests come from.
/// In-memory, so with several instances behind a load balancer each enforces its own budget (still bounded).
/// </summary>
internal sealed class PasswordResetThrottle(IMemoryCache cache, TimeProvider clock)
{
    private static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Window = TimeSpan.FromHours(1);
    private const int MaxPerWindow = 5;
    private readonly object _gate = new();

    private sealed class Budget
    {
        public DateTimeOffset WindowStart;
        public DateTimeOffset LastSent;
        public int Count;
    }

    public bool TryAcquire(string? identifier)
    {
        var key = "pwreset:" + (identifier ?? string.Empty).Trim().ToUpperInvariant();
        var now = clock.GetUtcNow();
        lock (_gate)
        {
            var budget = cache.GetOrCreate(key, entry =>
            {
                entry.AbsoluteExpirationRelativeToNow = Window;
                return new Budget { WindowStart = now, LastSent = DateTimeOffset.MinValue };
            })!;

            if (now - budget.WindowStart >= Window)
            {
                budget.WindowStart = now;
                budget.Count = 0;
            }
            if (now - budget.LastSent < Cooldown || budget.Count >= MaxPerWindow)
            {
                return false;
            }
            budget.LastSent = now;
            budget.Count++;
            return true;
        }
    }
}
