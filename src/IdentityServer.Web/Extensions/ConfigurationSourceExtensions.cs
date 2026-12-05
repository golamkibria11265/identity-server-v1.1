using Microsoft.Extensions.Configuration.EnvironmentVariables;
using Microsoft.Extensions.Configuration.Json;

namespace IdentityServer.Web.Extensions;

public static class ConfigurationSourceExtensions
{
    /// <summary>
    /// Application settings come only from appsettings.json and appsettings.{Environment}.json (Development or Production):
    /// never from environment variables or user secrets, so what runs is exactly what is in those files.
    /// The environment NAME (--environment, or ASPNETCORE_ENVIRONMENT set by an IDE launch profile) is host configuration and
    /// still decides which file is read.
    /// </summary>
    public static ConfigurationManager UseSettingsFilesOnly(this ConfigurationManager configuration)
    {
        foreach (var source in configuration.Sources.Where(IsEnvironmentOrUserSecrets).ToList())
        {
            configuration.Sources.Remove(source);
        }
        return configuration;
    }

    private static bool IsEnvironmentOrUserSecrets(IConfigurationSource source) => source switch
    {
        EnvironmentVariablesConfigurationSource environment => string.IsNullOrEmpty(environment.Prefix),
        JsonConfigurationSource json => string.Equals(json.Path, "secrets.json", StringComparison.OrdinalIgnoreCase),
        _ => false
    };
}
