namespace IdentityServer.Web.Middleware;

/// <summary>
/// Serves the same metadata at <c>/.well-known/oauth-authorization-server</c> (RFC 8414) as at <c>/.well-known/openid-configuration</c>.
/// MCP clients such as Claude look for the RFC 8414 location first and, when it is missing, fall back to guessing
/// <c>/authorize</c>, <c>/token</c> and <c>/register</c>, which do not exist here. OpenIddict only publishes the OIDC location,
/// so the request is rewritten before it reaches OpenIddict: one source of truth, identical issuer and endpoint values.
/// </summary>
public sealed class AuthorizationServerMetadataMiddleware(RequestDelegate next)
{
    public const string Rfc8414Path = "/.well-known/oauth-authorization-server";
    public const string OidcPath = "/.well-known/openid-configuration";

    public Task InvokeAsync(HttpContext context)
    {
        var request = context.Request;
        if ((HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method)) &&
            request.Path.Equals(Rfc8414Path, StringComparison.OrdinalIgnoreCase))
        {
            request.Path = OidcPath;
        }
        return next(context);
    }
}
