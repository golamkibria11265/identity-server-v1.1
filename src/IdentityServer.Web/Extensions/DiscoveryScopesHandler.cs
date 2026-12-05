using IdentityServer.Application.Common;
using Microsoft.Extensions.Caching.Memory;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace IdentityServer.Web.Extensions;

/// <summary>
/// Adds the API scopes defined in the database (for example "mcp:connect") to "scopes_supported" in the discovery document
/// (OIDC Discovery 1.0 §3, RFC 8414 §2). OpenIddict itself lists only scopes registered in code. The administrators-only scope
/// is left out: nothing is gained by advertising the management API to every client. The list is cached for a short time, because
/// discovery is requested often and scopes change rarely.
/// </summary>
internal sealed class DiscoveryScopesHandler(IOpenIddictScopeManager scopes, IMemoryCache cache)
    : IOpenIddictServerHandler<HandleConfigurationRequestContext>
{
    private const string CacheKey = "discovery:scopes";
    private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(60);

    public async ValueTask HandleAsync(HandleConfigurationRequestContext context)
    {
        var names = await cache.GetOrCreateAsync(CacheKey, async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = Lifetime;
            var list = new List<string>();
            await foreach (var scope in scopes.ListAsync(null, null, context.CancellationToken))
            {
                if (await scopes.GetNameAsync(scope, context.CancellationToken) is { Length: > 0 } name && name != AppScopes.IdentityManage)
                {
                    list.Add(name);
                }
            }
            return list;
        });

        foreach (var name in names ?? [])
        {
            context.Scopes.Add(name); // a set: standard scopes already listed are not repeated
        }
    }
}
