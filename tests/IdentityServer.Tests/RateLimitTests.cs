using System.Net;
using System.Threading.RateLimiting;
using IdentityServer.Web.RateLimiting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Logging.Abstractions;
using StackExchange.Redis;

namespace IdentityServer.Tests;

/// <summary>Runs only when IS_TEST_REDIS holds the address of a scratch Redis (for example localhost:6390).</summary>
public sealed class RedisFactAttribute : FactAttribute
{
    public const string Variable = "IS_TEST_REDIS";

    public RedisFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(Variable)))
        {
            Skip = $"Set {Variable} to a scratch Redis address (host:port) to run this test.";
        }
    }
}

public class RateLimitTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private static RedisFixedWindowRateLimiter Limiter(IConnectionMultiplexer redis, string prefix, string key, int permits) =>
        new(redis, prefix, "test", key, permits, TimeSpan.FromMinutes(1), TimeProvider.System, NullLogger.Instance);

    private static IConnectionMultiplexer Connect(string endpoint) =>
        ConnectionMultiplexer.Connect($"{endpoint},abortConnect=false,connectTimeout=500,syncTimeout=250,asyncTimeout=250");

    [Fact]
    public async Task When_redis_is_unreachable_the_instance_still_limits_on_its_own()
    {
        using var redis = Connect("127.0.0.1:1"); // nothing listens here
        using var limiter = Limiter(redis, "t:", "k", permits: 2);

        var results = new List<bool>();
        for (var i = 0; i < 4; i++)
        {
            using var lease = await limiter.AcquireAsync(1);
            results.Add(lease.IsAcquired);
        }

        Assert.Equal([true, true, false, false], results); // protection degrades to per-instance, it does not vanish or block everyone
    }

    [RedisFact]
    public async Task Instances_share_one_budget_per_client()
    {
        var endpoint = Environment.GetEnvironmentVariable(RedisFactAttribute.Variable)!;
        using var redisA = Connect(endpoint);
        using var redisB = Connect(endpoint);
        var prefix = "test-" + Guid.NewGuid().ToString("N")[..8] + ":";
        using var instanceA = Limiter(redisA, prefix, "client-1", permits: 3);
        using var instanceB = Limiter(redisB, prefix, "client-1", permits: 3);

        var results = new List<bool>();
        foreach (var limiter in new[] { instanceA, instanceB, instanceA, instanceB })
        {
            using var lease = await limiter.AcquireAsync(1);
            results.Add(lease.IsAcquired);
            if (!lease.IsAcquired)
            {
                Assert.True(lease.TryGetMetadata(MetadataName.RetryAfter, out var retry) && retry > TimeSpan.Zero);
            }
        }

        Assert.Equal([true, true, true, false], results); // 3 permits in total, not 3 per instance

        using var otherClient = Limiter(redisA, prefix, "client-2", permits: 3);
        using var fresh = await otherClient.AcquireAsync(1);
        Assert.True(fresh.IsAcquired); // budgets are per client
    }

    [RedisFact]
    public async Task Two_server_instances_refuse_the_same_client_together()
    {
        var endpoint = Environment.GetEnvironmentVariable(RedisFactAttribute.Variable)!;
        var prefix = "host-" + Guid.NewGuid().ToString("N")[..8] + ":";
        WebApplicationFactory<Program> Instance() => factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("Redis:ConnectionString", endpoint);
            b.UseSetting("Redis:KeyPrefix", prefix);
            b.UseSetting("Security:AuthRateLimitPerMinute", "3");
        });
        using var first = Instance();
        using var second = Instance();
        var clientA = first.CreateClient();
        var clientB = second.CreateClient();

        var statuses = new List<HttpStatusCode>();
        foreach (var client in new[] { clientA, clientB, clientA, clientB })
        {
            statuses.Add((await client.RequestTokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = "nobody", ["client_secret"] = "x" })).StatusCode);
        }

        Assert.NotEqual(HttpStatusCode.TooManyRequests, statuses[2]);
        Assert.Equal(HttpStatusCode.TooManyRequests, statuses[3]); // the 4th request overall, split across two servers
    }
}
