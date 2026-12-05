namespace IdentityServer.Web.Middleware;

/// <summary>OWASP secure-headers baseline. Token/login/admin responses are never cacheable.</summary>
public sealed class SecurityHeadersMiddleware(RequestDelegate next, IHostEnvironment environment)
{
    private static readonly string[] NoStorePrefixes = ["/connect", "/account", "/admin", "/api/v1"];

    // Everything the server renders (login, admin panel, JSON) needs no inline code and talks only to itself.
    private const string StrictPolicy =
        "default-src 'none'; style-src 'self'; img-src 'self' data:; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

    // Development tooling (Visual Studio Browser Link, dotnet watch / hot reload) injects a script that talks to its own
    // localhost port over HTTP and WebSocket. Allowed in Development only; every other environment keeps connect-src 'self'.
    private const string DevelopmentToolingConnect =
        "connect-src 'self' http://localhost:* ws://localhost:* http://127.0.0.1:* ws://127.0.0.1:*";

    /// <summary>The Content-Security-Policy for server-rendered pages and JSON.</summary>
    public static string Strict(bool isDevelopment) =>
        isDevelopment ? StrictPolicy.Replace("connect-src 'self'", DevelopmentToolingConnect, StringComparison.Ordinal) : StrictPolicy;

    // Swagger UI ships inline bootstrap script/styles and fetches its own JSON. Swagger is only enabled outside
    // production (Security:EnableSwagger), so this relaxation never applies to a production deployment by default.
    private const string SwaggerPolicy =
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

    private readonly string strictPolicy = Strict(environment.IsDevelopment());

    public Task InvokeAsync(HttpContext context)
    {
        context.Response.OnStarting(() =>
        {
            var headers = context.Response.Headers;
            headers["X-Content-Type-Options"] = "nosniff";
            headers["X-Frame-Options"] = "DENY";
            headers["Referrer-Policy"] = "no-referrer";
            headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()";
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            var path = context.Request.Path;

            // form-action is intentionally omitted: browsers enforce it on the post-login redirect to client apps.
            headers["Content-Security-Policy"] = path.StartsWithSegments("/swagger", StringComparison.OrdinalIgnoreCase)
                ? SwaggerPolicy
                : strictPolicy;

            if (NoStorePrefixes.Any(p => path.StartsWithSegments(p, StringComparison.OrdinalIgnoreCase)))
            {
                headers["Cache-Control"] = "no-store";
                headers["Pragma"] = "no-cache";
            }
            return Task.CompletedTask;
        });
        return next(context);
    }
}
