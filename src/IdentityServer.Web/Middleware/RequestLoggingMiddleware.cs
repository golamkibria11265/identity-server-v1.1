using System.Diagnostics;

namespace IdentityServer.Web.Middleware;

/// <summary>
/// One structured line per request: method, path, status, duration. Bodies, query strings and headers are
/// deliberately NOT logged (they contain passwords, tokens and PII - PCI-DSS 3.x / 10.x).
/// </summary>
public sealed class RequestLoggingMiddleware(RequestDelegate next, ILogger<RequestLoggingMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var started = Stopwatch.GetTimestamp();
        try
        {
            await next(context);
        }
        finally
        {
            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            var status = context.Response.StatusCode;
            var level = status >= 500 ? LogLevel.Error : status >= 400 ? LogLevel.Warning : LogLevel.Information;
            if (!context.Request.Path.StartsWithSegments("/health"))
            {
                // The route TEMPLATE, not the raw path: identifiers in paths (user ids, client ids) must not be written to logs.
                var route = (context.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText;
                logger.Log(level, "HTTP {Method} {Path} -> {StatusCode} in {Elapsed:0.0} ms",
                    context.Request.Method, route is null ? "(unmatched)" : "/" + route.TrimStart('/'), status, elapsed);
            }
        }
    }
}
