namespace IdentityServer.Web.Middleware;

/// <summary>
/// Runs right after <c>UseForwardedHeaders</c>. A trusted proxy's X-Forwarded-For is consumed there; if the header is still
/// present, the proxy that sent it is NOT in Security:KnownProxies / KnownNetworks. Every client then appears to come from
/// the proxy's address, which makes per-IP rate limits shared (one attacker can lock everyone out of sign-in) and the
/// audit log's IP column useless. Logged once per process, loudly, instead of failing silently.
/// </summary>
public sealed class UntrustedProxyWarningMiddleware(RequestDelegate next, ILogger<UntrustedProxyWarningMiddleware> logger)
{
    private int _warned; // one instance per pipeline, so "once per process" in practice

    public Task InvokeAsync(HttpContext context)
    {
        if (context.Request.Headers.ContainsKey("X-Forwarded-For") && Interlocked.Exchange(ref _warned, 1) == 0)
        {
            logger.LogWarning(
                "Received X-Forwarded-For from {ProxyAddress}, which is not a trusted proxy, so client IPs are NOT being " +
                "resolved. Rate limiting and audit IPs now see only the proxy. Add its address to Security:KnownProxies " +
                "(or its subnet to Security:KnownNetworks, e.g. \"172.16.0.0/12\" for Docker).",
                context.Connection.RemoteIpAddress);
        }
        return next(context);
    }
}
