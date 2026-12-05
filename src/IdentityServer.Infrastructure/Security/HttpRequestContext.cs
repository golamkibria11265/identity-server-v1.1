using IdentityServer.Application.Abstractions;
using OpenIddict.Abstractions;

namespace IdentityServer.Infrastructure.Security;

/// <summary>Adapts the ambient HttpContext to the application-level IRequestContext port.</summary>
internal sealed class HttpRequestContext(IHttpContextAccessor accessor) : IRequestContext
{

    public string? IpAddress => accessor.HttpContext?.Connection.RemoteIpAddress?.ToString();

    public string? CorrelationId =>
        accessor.HttpContext?.Items.TryGetValue(RequestContextKeys.CorrelationId, out var value) == true ? value as string : null;

    public string? ActorId
    {
        get
        {
            var user = accessor.HttpContext?.User;
            if (user?.Identity?.IsAuthenticated != true)
            {
                return null;
            }
            return user.FindFirst(OpenIddictConstants.Claims.Subject)?.Value
                   ?? user.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value;
        }
    }
}
