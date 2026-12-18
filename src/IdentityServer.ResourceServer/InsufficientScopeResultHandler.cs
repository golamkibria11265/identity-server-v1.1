using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;

namespace IdentityServer.ResourceServer;

/// <summary>
/// A valid token that lacks a scope is "403 insufficient_scope" with the scopes that were needed (RFC 6750 3.1), so a client
/// (an MCP client, a mobile app) knows it must ask the user for more permissions instead of treating it as a broken login.
/// </summary>
internal sealed class InsufficientScopeResultHandler : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler _default = new();

    public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
    {
        if (result.Forbidden && context.User.Identity?.IsAuthenticated == true)
        {
            var missing = result.AuthorizationFailure?.FailedRequirements.OfType<ScopeRequirement>()
                .SelectMany(r => r.Scopes).Where(s => !context.User.Scopes().Contains(s)).Distinct().ToList() ?? [];
            if (missing.Count > 0)
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                context.Response.Headers.WWWAuthenticate = $"Bearer error=\"insufficient_scope\", error_description=\"The token lacks a required scope.\", scope=\"{string.Join(' ', missing)}\"";
                return;
            }
        }
        await _default.HandleAsync(next, context, policy, result);
    }
}
