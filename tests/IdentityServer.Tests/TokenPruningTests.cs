using IdentityServer.Infrastructure.Background;
using IdentityServer.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Tests;

/// <summary>Runs only when IS_TEST_SQL holds a SQL Server connection string to a scratch database that has the migrations applied.</summary>
public sealed class SqlServerFactAttribute : FactAttribute
{
    public const string Variable = "IS_TEST_SQL";

    public SqlServerFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(Variable)))
        {
            Skip = $"Set {Variable} to a scratch SQL Server connection string to run this test.";
        }
    }
}

public class TokenPruningTests
{
    private static readonly DateTime Now = DateTime.UtcNow;

    private static DotNetContext Open() =>
        new(new DbContextOptionsBuilder<DotNetContext>().UseSqlServer(Environment.GetEnvironmentVariable(SqlServerFactAttribute.Variable)).Options);

    private static Task AddTokenAsync(DotNetContext db, string id, string status, int createdDaysAgo, int expiresInDays, string? authorizationId = null) =>
        db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO OpenIddictTokens (Id, Status, Type, CreationDate, ExpirationDate, AuthorizationId, Subject)
            VALUES ({id}, {status}, 'urn:ietf:params:oauth:token-type:access_token', {Now.AddDays(-createdDaysAgo)}, {Now.AddDays(expiresInDays)}, {authorizationId}, 'prune-test')
            """);

    private static Task AddAuthorizationAsync(DotNetContext db, string id, string status, string type, int createdDaysAgo) =>
        db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO OpenIddictAuthorizations (Id, Status, Type, CreationDate, Subject)
            VALUES ({id}, {status}, {type}, {Now.AddDays(-createdDaysAgo)}, 'prune-test')
            """);

    [SqlServerFact]
    public async Task Prunes_only_old_dead_rows_and_keeps_everything_still_usable()
    {
        var p = "p" + Guid.NewGuid().ToString("N")[..10];
        await using var db = Open();

        await AddAuthorizationAsync(db, p + "a-orphan", "valid", "ad-hoc", createdDaysAgo: 30);       // old ad-hoc grant, no tokens: goes
        await AddAuthorizationAsync(db, p + "a-revoked", "revoked", "permanent", createdDaysAgo: 30); // old and not valid: goes
        await AddAuthorizationAsync(db, p + "a-permanent", "valid", "permanent", createdDaysAgo: 30); // old but valid and permanent: stays
        await AddAuthorizationAsync(db, p + "a-live", "valid", "ad-hoc", createdDaysAgo: 30);         // still has a token: stays
        await AddAuthorizationAsync(db, p + "a-new", "revoked", "ad-hoc", createdDaysAgo: 1);         // not old enough: stays

        await AddTokenAsync(db, p + "t-expired", "valid", createdDaysAgo: 30, expiresInDays: -20);   // old and expired: goes
        await AddTokenAsync(db, p + "t-redeemed", "redeemed", createdDaysAgo: 30, expiresInDays: 5); // old and redeemed: goes
        await AddTokenAsync(db, p + "t-orphaned", "valid", createdDaysAgo: 30, expiresInDays: 5, authorizationId: p + "a-revoked"); // grant not valid: goes
        await AddTokenAsync(db, p + "t-recent", "redeemed", createdDaysAgo: 1, expiresInDays: 5);    // too recent: stays
        await AddTokenAsync(db, p + "t-usable", "valid", createdDaysAgo: 30, expiresInDays: 5, authorizationId: p + "a-live"); // still usable: stays

        // A tiny batch size proves the loop keeps going until nothing is left.
        var result = await TokenPruner.PruneAsync(db, new DateTimeOffset(Now.AddDays(-14), TimeSpan.Zero), new DateTimeOffset(Now, TimeSpan.Zero), batchSize: 1, CancellationToken.None);
        Assert.False(result.Skipped);

        var like = p + "%";
        var tokens = await db.Database.SqlQuery<string>($"SELECT Id AS Value FROM OpenIddictTokens WHERE Id LIKE {like}").ToListAsync();
        var auths = await db.Database.SqlQuery<string>($"SELECT Id AS Value FROM OpenIddictAuthorizations WHERE Id LIKE {like}").ToListAsync();

        Assert.Equal([p + "t-recent", p + "t-usable"], tokens.Order().ToArray());
        Assert.Equal([p + "a-live", p + "a-new", p + "a-permanent"], auths.Order().ToArray());

        // cleanup of the survivors so the scratch database stays tidy
        await db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM OpenIddictTokens WHERE Id LIKE {like}");
        await db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM OpenIddictAuthorizations WHERE Id LIKE {like}");
    }

    [SqlServerFact]
    public async Task A_second_pruner_skips_while_the_first_holds_the_lock()
    {
        await using var first = Open();
        await using var second = Open();
        await first.Database.OpenConnectionAsync();
        await first.Database.ExecuteSqlRawAsync("DECLARE @r int; EXEC @r = sp_getapplock @Resource='identityserver-token-pruning', @LockMode='Exclusive', @LockOwner='Session', @LockTimeout=0");

        var result = await TokenPruner.PruneAsync(second, DateTimeOffset.UtcNow.AddDays(-14), DateTimeOffset.UtcNow, 10, CancellationToken.None);

        Assert.True(result.Skipped);
    }
}
