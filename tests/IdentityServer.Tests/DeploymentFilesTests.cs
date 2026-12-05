using System.Text;
using System.Text.RegularExpressions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Configuration;
using IdentityServer.Infrastructure.DependencyInjection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace IdentityServer.Tests;

/// <summary>The shipped Production examples must stay safe: they are what operators copy to a server.</summary>
public class DeploymentFilesTests
{
    private static string RepoFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "IdentityServer.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return Path.Combine([dir!.FullName, .. parts]);
    }

    /// <summary>The example with every [PLACEHOLDER] replaced by a harmless real-looking value, as an operator would after filling it in.</summary>
    private static IConfiguration FilledIn(string file)
    {
        var json = Regex.Replace(File.ReadAllText(RepoFile("deploy", file)), @"\[[A-Z][A-Z0-9_]*\]", "example");
        return new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json))).Build();
    }

    private static IConfiguration Untouched(string file) =>
        new ConfigurationBuilder().AddJsonStream(new MemoryStream(File.ReadAllBytes(RepoFile("deploy", file)))).Build();

    private sealed class ProductionEnv : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Production";
        public string ApplicationName { get; set; } = "IdentityServer";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    [Theory]
    [InlineData("appsettings.Production.example.json")]
    [InlineData("appsettings.Docker.example.json")]
    public void The_example_passes_the_servers_startup_safety_checks_once_filled_in(string file)
    {
        var configuration = FilledIn(file);
        var validation = new ProductionSafetyValidation(new ProductionEnv(), configuration);

        var token = validation.Validate(null, configuration.GetSection(TokenServerOptions.Section).Get<TokenServerOptions>()!);
        var security = validation.Validate(null, configuration.GetSection(SecurityOptions.Section).Get<SecurityOptions>()!);

        Assert.False(token.Failed, token.FailureMessage);
        Assert.False(security.Failed, security.FailureMessage);
    }

    [Theory]
    [InlineData("appsettings.Production.example.json")]
    [InlineData("appsettings.Docker.example.json")]
    public void The_untouched_example_is_refused_until_the_placeholders_are_replaced(string file)
    {
        var configuration = Untouched(file);
        var validation = new ProductionSafetyValidation(new ProductionEnv(), configuration);

        var security = validation.Validate(null, configuration.GetSection(SecurityOptions.Section).Get<SecurityOptions>()!);

        Assert.True(security.Failed);
        Assert.Contains("placeholder", security.FailureMessage);
    }

    [Fact]
    public void The_docker_example_lets_the_containers_own_localhost_health_check_through_host_filtering()
    {
        // The Dockerfile HEALTHCHECK calls http://localhost:5010: with AllowedHosts set to the public name only, it would get 400.
        Assert.Contains("localhost", FilledIn("appsettings.Docker.example.json")["AllowedHosts"]!.Split(';'));
        Assert.Contains("http://localhost:5010", File.ReadAllText(RepoFile("deploy", "Dockerfile")));
    }

    [Fact]
    public void The_production_example_listens_on_loopback_http_and_trusts_only_the_local_proxy()
    {
        var configuration = FilledIn("appsettings.Production.example.json");

        Assert.Equal("http://127.0.0.1:5010", configuration["Kestrel:Endpoints:Http:Url"]);
        Assert.Equal("127.0.0.1", configuration["Security:KnownProxies:0"]);
        Assert.Null(configuration["Kestrel:Endpoints:Https:Url"]);
    }

    [Theory]
    [InlineData("appsettings.Production.example.json")]
    [InlineData("appsettings.Docker.example.json")]
    [InlineData("identityserver.service")]
    [InlineData("nginx-identityserver.conf")]
    [InlineData("docker-compose.yml")]
    public void Deployment_files_contain_placeholders_not_secrets(string file)
    {
        var text = File.ReadAllText(RepoFile("deploy", file));

        foreach (Match secret in Regex.Matches(text, "\"\\w*(Password|EncryptionKey)\"\\s*:\\s*\"([^\"]*)\""))
        {
            Assert.True(Placeholders.Contains(secret.Groups[2].Value), $"{file}: {secret.Groups[1].Value} is not a placeholder");
        }
        foreach (Match password in Regex.Matches(text, "Password=([^;\"]*)"))
        {
            Assert.True(Placeholders.Contains(password.Groups[1].Value), $"{file}: a connection-string password is not a placeholder");
        }
        Assert.DoesNotContain("User Id=sa", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("EnablePasswordFlow", text);
        Assert.DoesNotContain("LegacyResponseFields", text);
    }

    [Fact]
    public void Nothing_in_the_deployment_files_feeds_application_settings_through_environment_variables()
    {
        // Settings come only from appsettings.Production.json. ASPNETCORE_ENVIRONMENT may still name the environment (Dockerfile).
        Assert.DoesNotContain("EnvironmentFile", File.ReadAllText(RepoFile("deploy", "identityserver.service")));
        Assert.False(File.Exists(RepoFile("deploy", "identityserver.env.example")));

        var compose = File.ReadAllText(RepoFile("deploy", "docker-compose.yml"));
        var identityService = compose[compose.IndexOf("  identity:", StringComparison.Ordinal)..compose.IndexOf("  sqlserver:", StringComparison.Ordinal)];
        Assert.DoesNotContain("environment:", identityService);
        Assert.DoesNotContain("TokenServer__", compose);
        Assert.DoesNotContain("ConnectionStrings__", compose);
    }

    [Fact]
    public void The_deployment_guide_offers_both_a_self_signed_and_a_ca_issued_signing_certificate()
    {
        var guide = File.ReadAllText(RepoFile("docs", "deployment.md"));

        Assert.Contains("-x509", guide);                             // self-signed signing key (standard for tokens)
        Assert.Contains("New-SigningCertificate", guide);
        Assert.Contains("signing.csr", guide);                       // the CA-issued route
        Assert.Contains("certbot", guide);                           // the HTTPS certificate is always CA-issued
        Assert.Contains("AllowEphemeralSigningKey", guide);          // the stop-gap without any certificate
        Assert.True(File.Exists(RepoFile("scripts", "New-SigningCertificate.ps1")));
    }

    [Fact]
    public void The_deployment_guide_keeps_secrets_in_the_settings_file_not_in_an_environment_file()
    {
        var guide = File.ReadAllText(RepoFile("docs", "deployment.md"));

        Assert.DoesNotContain("/etc/identityserver/env", guide);
        Assert.DoesNotContain("EnvironmentFile", guide);
        Assert.Contains("appsettings.Production.json", guide);
        Assert.Contains("--exclude 'appsettings.Production.json'", guide);   // updates must not overwrite the server's secrets file
    }
}
