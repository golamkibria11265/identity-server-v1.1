using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Infrastructure.Auditing;

/// <summary>Single responsibility: persist audit records. Failures are logged but never break the business operation.</summary>
internal sealed class AuditWriter(
    DotNetContext db,
    IRequestContext requestContext,
    TimeProvider clock,
    ILogger<AuditWriter> logger) : IAuditWriter
{
    public async Task WriteAsync(string action, bool success, string? target = null, string? details = null, string? actorOverride = null, CancellationToken ct = default)
    {
        try
        {
            db.AuditLogs.Add(new AuditLog
            {
                TimestampUtc = clock.GetUtcNow().UtcDateTime,
                Action = action,
                Success = success,
                ActorId = Truncate(actorOverride ?? requestContext.ActorId ?? "system", 100),
                Target = Truncate(target, 256),
                IpAddress = Truncate(requestContext.IpAddress, 64),
                CorrelationId = Truncate(requestContext.CorrelationId, 64),
                Details = Truncate(details, 2000)
            });
            await db.SaveChangesAsync(ct);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to persist audit record {Action}", action);
        }
    }

    private static string? Truncate(string? value, int max) =>
        value is null ? null : value.Length <= max ? value : value[..max];
}

internal sealed class AuditReader(DotNetContext db) : IAuditReader
{
    public async Task<PagedResult<AuditLogDto>> QueryAsync(AuditQuery query, CancellationToken ct = default)
    {
        var page = Math.Clamp(query.Page, 1, PageRequest.MaxPage);
        var size = Math.Clamp(query.PageSize, 1, PageRequest.MaxPageSize);

        IQueryable<AuditLog> logs = db.AuditLogs.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(query.Action))
        {
            var action = query.Action.Trim();
            logs = logs.Where(l => l.Action.Contains(action));
        }
        if (!string.IsNullOrWhiteSpace(query.Actor))
        {
            var actor = query.Actor.Trim();
            logs = logs.Where(l => l.ActorId == actor);
        }
        if (query.Success is { } success)
        {
            logs = logs.Where(l => l.Success == success);
        }

        var total = await logs.CountAsync(ct);
        var items = await logs.OrderByDescending(l => l.Id)
            .Skip((page - 1) * size).Take(size)
            .Select(l => new AuditLogDto(l.Id, l.TimestampUtc, l.Action, l.Success, l.ActorId, l.Target, l.IpAddress, l.CorrelationId, l.Details))
            .ToListAsync(ct);
        return new PagedResult<AuditLogDto>(items, page, size, total);
    }
}
