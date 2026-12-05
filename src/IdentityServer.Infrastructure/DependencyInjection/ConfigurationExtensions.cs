using IdentityServer.Application.Configuration;
using Microsoft.Extensions.Options;

namespace IdentityServer.Infrastructure.DependencyInjection;

public static class ConfigurationExtensions
{
    /// <summary>Strongly-typed, validated-on-start configuration. A misconfigured instance refuses to boot.</summary>
    internal static IServiceCollection AddAppOptions(this IServiceCollection services, IConfiguration configuration, IHostEnvironment environment)
    {
        var safety = new ProductionSafetyValidation(environment, configuration);
        services.AddSingleton<IValidateOptions<TokenServerOptions>>(safety);
        services.AddSingleton<IValidateOptions<SecurityOptions>>(safety);
        services.AddOptions<TokenServerOptions>().Bind(configuration.GetSection(TokenServerOptions.Section)).ValidateDataAnnotations().ValidateOnStart();
        services.AddOptions<SecurityOptions>().Bind(configuration.GetSection(SecurityOptions.Section)).ValidateDataAnnotations().ValidateOnStart();
        services.AddOptions<DatabaseOptions>().Bind(configuration.GetSection(DatabaseOptions.Section));
        services.AddOptions<BootstrapSuperAdminOptions>().Bind(configuration.GetSection(BootstrapSuperAdminOptions.Section));
        services.AddOptions<SeedOptions>().Bind(configuration.GetSection(SeedOptions.Section));
        services.AddOptions<RegistrationOptions>().Bind(configuration.GetSection(RegistrationOptions.Section));
        services.AddSingleton(TimeProvider.System);
        return services;
    }

    public static T GetOptions<T>(this IConfiguration configuration, string section) where T : new() =>
        configuration.GetSection(section).Get<T>() ?? new T();

    /// <summary>Development and automated tests may use ephemeral keys; every other environment must supply real ones.</summary>
    public static bool IsStrict(this IHostEnvironment env) =>
        !(env.IsDevelopment() || string.Equals(env.EnvironmentName, "Testing", StringComparison.OrdinalIgnoreCase));
}
