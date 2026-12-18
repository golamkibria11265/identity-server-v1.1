using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using OpenIddict.Validation.SystemNetHttp;
using OpenIddict.Validation.AspNetCore;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.ResourceServer;

public static class ResourceServerExtensions
{
    public const string Scheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;

    /// <summary>
    /// Makes this application a resource server of the identity server: every request with a bearer token is validated offline
    /// (signature from the published keys, issuer, audience, lifetime and token type) - no call to the identity server per request.
    /// </summary>
    public static IServiceCollection AddIdentityServerResourceServer(this IServiceCollection services, Action<ResourceServerOptions> configure)
    {
        var settings = new ResourceServerOptions();
        configure(settings);
        settings.Validate();

        services.AddSingleton<IAuthorizationHandler, ScopeHandler>();
        services.AddSingleton<IAuthorizationMiddlewareResultHandler, InsufficientScopeResultHandler>();

        services.AddOpenIddict().AddValidation(options =>
        {
            options.SetIssuer(new Uri(settings.Authority));
            options.AddAudiences(settings.Audience);
            options.UseSystemNetHttp();
            options.UseAspNetCore();
        });

        if (settings.BackchannelHandler is { } handler)
        {
            // OpenIddict only accepts an HttpClientHandler as primary handler, so the replacement sits in front of it and answers the request itself.
            // Applied to every named client so this does not depend on the validation client's name.
            services.ConfigureAll<Microsoft.Extensions.Http.HttpClientFactoryOptions>(
                o => o.HttpMessageHandlerBuilderActions.Add(builder => builder.AdditionalHandlers.Add(new ForwardingHandler(handler))));
        }

        services.AddAuthentication(options =>
        {
            options.DefaultScheme = Scheme;
            options.DefaultChallengeScheme = Scheme;
        });
        return services;
    }

    /// <summary>The scopes a token carries. They arrive as one space-separated claim or as several claims; both are understood.</summary>
    public static IReadOnlySet<string> Scopes(this ClaimsPrincipal user) =>
        user.FindAll(c => c.Type is "scope" or "oi_scp").SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToHashSet(StringComparer.Ordinal);

    /// <summary>Requires that the token carries every one of <paramref name="scopes"/>.</summary>
    public static AuthorizationPolicyBuilder RequireScope(this AuthorizationPolicyBuilder builder, params string[] scopes) =>
        builder.RequireAuthenticatedUser().AddRequirements(new ScopeRequirement(scopes));

    /// <summary>Adds a named policy such as <c>options.AddScopePolicy("crm.search", "mcp.crm:search")</c>.</summary>
    public static AuthorizationOptions AddScopePolicy(this AuthorizationOptions options, string policyName, params string[] scopes)
    {
        options.AddPolicy(policyName, policy => policy.RequireScope(scopes));
        return options;
    }
}

public sealed class ScopeRequirement(IReadOnlyList<string> scopes) : IAuthorizationRequirement
{
    public IReadOnlyList<string> Scopes { get; } = scopes;
}

internal sealed class ScopeHandler : AuthorizationHandler<ScopeRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, ScopeRequirement requirement)
    {
        var granted = context.User.Scopes();
        if (requirement.Scopes.All(granted.Contains))
        {
            context.Succeed(requirement);
        }
        return Task.CompletedTask;
    }
}

/// <summary>Answers requests with another handler instead of the network (used for <see cref="ResourceServerOptions.BackchannelHandler"/>).</summary>
internal sealed class ForwardingHandler(HttpMessageHandler target) : DelegatingHandler
{
    private readonly HttpMessageInvoker _invoker = new(target, disposeHandler: false);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        _invoker.SendAsync(request, cancellationToken);
}
