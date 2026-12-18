using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using IdentityServer.Infrastructure.Persistence;

namespace IdentityServer.Infrastructure.Background;

/// <summary>
/// Deletes dead OpenIddict rows in small batches. OpenIddict's own PruneAsync (7.x) issues one unbounded DELETE over a join that
/// EF Core 8 cannot translate, and one huge delete would also hold locks for a long time on a busy token table.
/// Rules match OpenIddict's: a token goes when it is old AND (not usable: status other than valid/inactive, expired, or its
/// grant is no longer valid); a grant goes when it is old AND (not valid, or an ad-hoc grant that has no tokens left).
/// </summary>
internal static class TokenPruner
{
    public const int DefaultBatchSize = 2_000;
    private const string LockName = "identityserver-token-pruning";

    public sealed record Result(int Tokens, int Authorizations, bool Skipped);

    /// <summary>
    /// Runs one pruning pass. A SQL Server application lock makes sure only one instance prunes at a time when several run
    /// behind a load balancer; an instance that does not get the lock skips the pass.
    /// </summary>
    public static async Task<Result> PruneAsync(DotNetContext db, DateTimeOffset threshold, DateTimeOffset now, int batchSize, CancellationToken ct)
    {
        if (!db.Database.IsRelational())
        {
            return new Result(0, 0, Skipped: true); // in-memory test provider: there is nothing to run SQL against
        }

        var connection = db.Database.GetDbConnection();
        var wasClosed = connection.State != System.Data.ConnectionState.Open;
        await db.Database.OpenConnectionAsync(ct);
        try
        {
            if (!await TryLockAsync(db, ct))
            {
                return new Result(0, 0, Skipped: true);
            }
            try
            {
                var created = threshold.UtcDateTime;
                var current = now.UtcDateTime;

                var tokens = await DrainAsync(batchSize, ct, () => db.Database.ExecuteSqlInterpolatedAsync($"""
                    DELETE TOP ({batchSize}) t
                    FROM OpenIddictTokens AS t
                    LEFT JOIN OpenIddictAuthorizations AS a ON a.Id = t.AuthorizationId
                    WHERE t.CreationDate < {created}
                      AND (   (t.Status IS NULL OR t.Status NOT IN ('valid', 'inactive'))
                           OR (t.ExpirationDate IS NOT NULL AND t.ExpirationDate < {current})
                           OR (t.AuthorizationId IS NOT NULL AND (a.Id IS NULL OR a.Status <> 'valid')))
                    """, ct));

                var authorizations = await DrainAsync(batchSize, ct, () => db.Database.ExecuteSqlInterpolatedAsync($"""
                    DELETE TOP ({batchSize}) a
                    FROM OpenIddictAuthorizations AS a
                    WHERE a.CreationDate < {created}
                      AND NOT EXISTS (SELECT 1 FROM OpenIddictTokens AS t WHERE t.AuthorizationId = a.Id)
                      AND (a.Status IS NULL OR a.Status <> 'valid' OR a.Type = 'ad-hoc')
                    """, ct));

                return new Result(tokens, authorizations, Skipped: false);
            }
            finally
            {
                await ReleaseAsync(db);
            }
        }
        finally
        {
            if (wasClosed)
            {
                await db.Database.CloseConnectionAsync();
            }
        }
    }

    private static async Task<int> DrainAsync(int batchSize, CancellationToken ct, Func<Task<int>> deleteBatch)
    {
        var total = 0;
        int deleted;
        do
        {
            deleted = await deleteBatch();
            total += deleted;
            if (deleted == batchSize)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(100), ct); // let normal traffic through between batches
            }
        }
        while (deleted == batchSize && !ct.IsCancellationRequested);
        return total;
    }

    private static async Task<bool> TryLockAsync(DotNetContext db, CancellationToken ct)
    {
        var result = new SqlParameter("@result", System.Data.SqlDbType.Int) { Direction = System.Data.ParameterDirection.Output };
        await db.Database.ExecuteSqlRawAsync(
            "EXEC @result = sp_getapplock @Resource = @name, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 0",
            [result, new SqlParameter("@name", LockName)], ct);
        return result.Value is int code && code >= 0;
    }

    private static Task ReleaseAsync(DotNetContext db) =>
        db.Database.ExecuteSqlRawAsync("EXEC sp_releaseapplock @Resource = @name, @LockOwner = 'Session'", new SqlParameter("@name", LockName));
}
