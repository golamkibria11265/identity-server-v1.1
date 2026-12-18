using System.Diagnostics.Metrics;
using System.Threading.RateLimiting;
using StackExchange.Redis;

namespace IdentityServer.Web.RateLimiting;

/// <summary>Counters an operator can alert on (exported when Telemetry:OtlpEndpoint is set, readable with dotnet-counters otherwise).</summary>
public static class IdentityMetrics
{
    public const string MeterName = "IdentityServer";
    private static readonly Meter Meter = new(MeterName, "1.0");

    public static readonly Counter<long> RateLimitRejections =
        Meter.CreateCounter<long>("identityserver.ratelimit.rejections", description: "Requests refused with 429, by policy.");

    public static readonly Counter<long> RateLimitFallbacks =
        Meter.CreateCounter<long>("identityserver.ratelimit.redis_fallbacks", description: "Times Redis was unreachable and the instance counted on its own.");
}

/// <summary>
/// A fixed-window limit whose counter lives in Redis, so every instance behind the load balancer shares one budget per client.
/// If Redis cannot be reached the instance falls back to counting locally: protection degrades to per-instance limits instead of
/// disappearing (a credential endpoint must never become unlimited because a cache is down) or refusing everyone.
/// </summary>
public sealed class RedisFixedWindowRateLimiter : RateLimiter
{
    // Atomic: count the request and, on the first one in a window, start the expiry. A crash between two separate commands
    // could otherwise leave a counter that never expires.
    private const string Script = """
        local count = redis.call('INCRBY', KEYS[1], ARGV[1])
        if count == tonumber(ARGV[1]) then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
        return count
        """;

    private readonly IConnectionMultiplexer _redis;
    private readonly string _keyPrefix;
    private readonly string _policy;
    private readonly int _permitLimit;
    private readonly TimeSpan _window;
    private readonly TimeProvider _clock;
    private readonly ILogger _logger;
    private readonly FixedWindowRateLimiter _local;
    private long _lastWarningTicks;

    public RedisFixedWindowRateLimiter(
        IConnectionMultiplexer redis, string keyPrefix, string policy, string partitionKey, int permitLimit, TimeSpan window, TimeProvider clock, ILogger logger)
    {
        _redis = redis;
        _keyPrefix = $"{keyPrefix}rl:{policy}:{partitionKey}:";
        _policy = policy;
        _permitLimit = permitLimit;
        _window = window;
        _clock = clock;
        _logger = logger;
        _local = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
        {
            PermitLimit = permitLimit, Window = window, QueueLimit = 0, AutoReplenishment = true
        });
    }

    public override TimeSpan? IdleDuration => _window;

    public override RateLimiterStatistics? GetStatistics() => null;

    protected override RateLimitLease AttemptAcquireCore(int permitCount) => _local.AttemptAcquire(permitCount); // never block a thread on the network

    protected override async ValueTask<RateLimitLease> AcquireAsyncCore(int permitCount, CancellationToken cancellationToken)
    {
        try
        {
            var windowSeconds = (long)_window.TotalSeconds;
            var now = _clock.GetUtcNow();
            var windowIndex = now.ToUnixTimeSeconds() / windowSeconds;
            var key = (RedisKey)(_keyPrefix + windowIndex);

            var result = await _redis.GetDatabase().ScriptEvaluateAsync(
                Script, [key], [permitCount, (long)(_window.TotalMilliseconds + 5_000)]).WaitAsync(TimeSpan.FromMilliseconds(250), cancellationToken);
            var count = (long)result;

            if (count <= _permitLimit)
            {
                return new Lease(true, null);
            }
            var retryAfter = TimeSpan.FromSeconds(Math.Max(1, (windowIndex + 1) * windowSeconds - now.ToUnixTimeSeconds()));
            return new Lease(false, retryAfter);
        }
        catch (Exception ex) when (ex is RedisException or TimeoutException or ObjectDisposedException)
        {
            IdentityMetrics.RateLimitFallbacks.Add(1);
            WarnOnce(ex);
            return _local.AttemptAcquire(permitCount);
        }
    }

    private void WarnOnce(Exception ex)
    {
        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastWarningTicks);
        if (now - last > 60_000 && Interlocked.CompareExchange(ref _lastWarningTicks, now, last) == last)
        {
            _logger.LogWarning(ex, "Redis is unreachable: rate limits fall back to per-instance counting until it returns.");
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _local.Dispose();
        }
        base.Dispose(disposing);
    }

    private sealed class Lease(bool acquired, TimeSpan? retryAfter) : RateLimitLease
    {
        public override bool IsAcquired => acquired;
        public override IEnumerable<string> MetadataNames => retryAfter is null ? [] : [MetadataName.RetryAfter.Name];

        public override bool TryGetMetadata(string metadataName, out object? metadata)
        {
            if (retryAfter is { } value && metadataName == MetadataName.RetryAfter.Name)
            {
                metadata = value;
                return true;
            }
            metadata = null;
            return false;
        }
    }
}
