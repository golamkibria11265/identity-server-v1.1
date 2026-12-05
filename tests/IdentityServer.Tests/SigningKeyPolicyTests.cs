using IdentityServer.Web.Extensions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace IdentityServer.Tests;

/// <summary>Outside Development a signing certificate is required unless an operator explicitly accepts an in-memory key.</summary>
public class SigningKeyPolicyTests
{
    private sealed class Env(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "IdentityServer";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private static readonly string TestEncryptionKey = Convert.ToBase64String(new byte[32]); // test-only value

    private static bool IsTheWarning(ServiceDescriptor d) =>
        d.ServiceType == typeof(IHostedService) && d.ImplementationType?.Name == "EphemeralSigningKeyWarning";

    private static ServiceCollection Register(string environment, Dictionary<string, string?> settings)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        var services = new ServiceCollection();
        services.AddOpenIddictServer(configuration, new Env(environment));
        return services;
    }

    [Fact]
    public void Production_without_a_signing_certificate_is_refused_by_default()
    {
        var error = Assert.Throws<InvalidOperationException>(() =>
            Register("Production", new() { ["TokenServer:EncryptionKey"] = TestEncryptionKey }));

        Assert.Contains("SigningCertificatePath", error.Message);
        Assert.Contains("AllowEphemeralSigningKey", error.Message);
    }

    [Fact]
    public void Production_can_run_without_a_certificate_when_the_operator_opts_in_and_a_warning_is_registered()
    {
        var services = Register("Production", new()
        {
            ["TokenServer:AllowEphemeralSigningKey"] = "true",
            ["TokenServer:EncryptionKey"] = TestEncryptionKey
        });

        Assert.Contains(services, IsTheWarning);   // the loud start-up warning
    }

    [Theory]
    [InlineData("TokenServer:SigningCertificatePassword")]
    [InlineData("TokenServer:EncryptionKey")]
    [InlineData("TokenServer:SigningCertificatePath")]
    public void A_secret_left_as_a_template_placeholder_gets_a_readable_message(string key)
    {
        var settings = new Dictionary<string, string?> { ["TokenServer:EncryptionKey"] = TestEncryptionKey, [key] = "[SOME_PLACEHOLDER]" };

        var error = Assert.Throws<InvalidOperationException>(() => Register("Production", settings));

        Assert.Contains("placeholder", error.Message);
        Assert.Contains(key.Split(':')[1], error.Message);
    }

    [Fact]
    public void Opting_out_of_the_signing_certificate_does_not_relax_the_encryption_key()
    {
        var error = Assert.Throws<InvalidOperationException>(() =>
            Register("Production", new() { ["TokenServer:AllowEphemeralSigningKey"] = "true" }));

        Assert.Contains("EncryptionKey", error.Message);
    }

    [Fact]
    public void Development_needs_no_certificate_and_logs_no_production_warning()
    {
        var services = Register("Development", []);

        Assert.DoesNotContain(services, IsTheWarning);
    }

    [Fact]
    public void A_configured_certificate_path_means_no_in_memory_key_warning()
    {
        // The file does not exist, which proves the certificate branch is the one taken (and that it is validated).
        var error = Assert.Throws<InvalidOperationException>(() => Register("Production", new()
        {
            ["TokenServer:SigningCertificatePath"] = "/does/not/exist.pfx",
            ["TokenServer:AllowEphemeralSigningKey"] = "true",
            ["TokenServer:EncryptionKey"] = TestEncryptionKey
        }));

        Assert.Contains("does not exist", error.Message);
    }
}
