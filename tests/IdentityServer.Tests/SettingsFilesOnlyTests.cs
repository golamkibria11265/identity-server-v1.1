using IdentityServer.Web.Extensions;
using Microsoft.AspNetCore.Builder;

namespace IdentityServer.Tests;

/// <summary>Settings come from appsettings.json + appsettings.{Environment}.json only, never from the process environment.</summary>
public class SettingsFilesOnlyTests
{
    private const string Variable = "IdentityServerSettingsProbe__Value";
    private const string Key = "IdentityServerSettingsProbe:Value";

    [Fact]
    public void Environment_variables_are_not_a_source_of_application_settings()
    {
        Environment.SetEnvironmentVariable(Variable, "from-the-environment");
        try
        {
            var builder = WebApplication.CreateBuilder();
            Assert.Equal("from-the-environment", builder.Configuration[Key]); // precondition: the default builder does read it

            builder.Configuration.UseSettingsFilesOnly();

            Assert.Null(builder.Configuration[Key]);
        }
        finally
        {
            Environment.SetEnvironmentVariable(Variable, null);
        }
    }

    [Fact]
    public void The_json_settings_files_are_still_read()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });

        builder.Configuration.UseSettingsFilesOnly();

        Assert.Contains(builder.Configuration.Sources, s => s is Microsoft.Extensions.Configuration.Json.JsonConfigurationSource j
                                                         && j.Path == "appsettings.json");
        Assert.Contains(builder.Configuration.Sources, s => s is Microsoft.Extensions.Configuration.Json.JsonConfigurationSource j
                                                         && j.Path == "appsettings.Production.json");
    }

    [Fact]
    public void User_secrets_are_not_a_source_either()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });

        builder.Configuration.UseSettingsFilesOnly();

        Assert.DoesNotContain(builder.Configuration.Sources, s => s is Microsoft.Extensions.Configuration.Json.JsonConfigurationSource j
                                                               && string.Equals(j.Path, "secrets.json", StringComparison.OrdinalIgnoreCase));
    }
}
