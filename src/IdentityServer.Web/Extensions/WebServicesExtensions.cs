using IdentityServer.Web.Authorization;
using IdentityServer.Web.OAuth;
using Microsoft.AspNetCore.Authorization;

namespace IdentityServer.Web.Extensions;

public static class WebServicesExtensions
{
    /// <summary>Registers the protocol-edge services owned by the host: OAuth grant strategies, principal factories, authz handlers.</summary>
    public static IServiceCollection AddWebServices(this IServiceCollection services)
    {
        services.AddScoped<IUserPrincipalFactory, UserPrincipalFactory>();
        services.AddSingleton<IClientPrincipalFactory, ClientPrincipalFactory>();

        // Open/Closed: a new grant type is a new ITokenGrantHandler registered here.
        services.AddScoped<ITokenGrantHandler, ClientCredentialsGrantHandler>();
        services.AddScoped<ITokenGrantHandler, CodeAndRefreshGrantHandler>();

        services.AddSingleton<IAuthorizationHandler, RoleOrScopeHandler>();

        // OIDC Back-Channel Logout: server-to-server POSTs to applications, with a short timeout so sign-out never hangs.
        services.AddScoped<IBackchannelLogout, BackchannelLogoutService>();
        services.AddScoped<IConsentStore, ConsentStore>();
        services.AddSingleton<ConsentTickets>();
        services.AddHttpClient(BackchannelLogoutService.HttpClientName, client => client.Timeout = TimeSpan.FromSeconds(5));
        return services;
    }
}
