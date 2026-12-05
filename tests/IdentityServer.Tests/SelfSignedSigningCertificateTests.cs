using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using IdentityServer.Infrastructure.Security;
using IdentityServer.Web.Extensions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace IdentityServer.Tests;

/// <summary>
/// End-to-end proof that a self-signed token-signing certificate (as made by scripts/New-SigningCertificate.ps1 or the openssl
/// commands in docs/deployment.md) is loaded, published in the JWKS, and actually used to sign tokens.
/// </summary>
public class SelfSignedSigningCertificateTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    internal sealed record TestCertificate(string Path, string Password, X509Certificate2 Public) : IDisposable
    {
        public void Dispose()
        {
            Public.Dispose();
            try { File.Delete(Path); } catch (IOException) { }
        }
    }

    /// <summary>Same recipe as the PowerShell 7 branch of New-SigningCertificate.ps1 (RSA, SHA-256, DigitalSignature key usage).</summary>
    internal static TestCertificate CreateSelfSigned(DateTimeOffset notBefore, DateTimeOffset notAfter, bool includePrivateKey = true)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=identity-server-signing", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        using var certificate = request.CreateSelfSigned(notBefore, notAfter);

        var password = Guid.NewGuid().ToString("N"); // test-only value
        var path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"signing-{Guid.NewGuid():N}.pfx");
        File.WriteAllBytes(path, includePrivateKey
            ? certificate.Export(X509ContentType.Pfx, password)
            : certificate.Export(X509ContentType.Cert));
        return new TestCertificate(path, password, new X509Certificate2(certificate.Export(X509ContentType.Cert)));
    }

    /// <summary>Starts the real app with the given signing certificate and proves tokens are signed with exactly that key.</summary>
    internal static async Task AssertServerSignsTokensWith(ApiFactory factory, string pfxPath, string password, X509Certificate2 expected)
    {
        // UseSetting (not ConfigureAppConfiguration): Program.cs reads the signing settings while registering services,
        // before test-host app-configuration callbacks are applied.
        using var app = factory.WithWebHostBuilder(builder => builder
            .UseSetting("TokenServer:SigningCertificatePath", pfxPath)
            .UseSetting("TokenServer:SigningCertificatePassword", password));
        var client = app.CreateClient();

        // 1. The JWKS publishes this certificate's public key.
        var expectedModulus = Base64Url(expected.GetRSAPublicKey()!.ExportParameters(false).Modulus!);
        var jwks = await (await client.GetAsync("/.well-known/jwks")).ReadJsonAsync();
        var key = jwks.GetProperty("keys").EnumerateArray()
            .SingleOrDefault(k => k.TryGetProperty("n", out var n) && n.GetString() == expectedModulus);
        Assert.True(key.ValueKind == JsonValueKind.Object, "the JWKS does not publish the configured certificate's key: " + jwks);

        // 2. A real token is signed with it: verify the RS256 signature with the certificate's public key.
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], ["read"]);
        var token = await client.GetClientCredentialsTokenAsync(id, secret, "read");
        var parts = token.Split('.');
        var header = JsonDocument.Parse(FromBase64Url(parts[0])).RootElement;

        Assert.Equal("RS256", header.GetProperty("alg").GetString());
        Assert.Equal(key.GetProperty("kid").GetString(), header.GetProperty("kid").GetString());
        Assert.True(expected.GetRSAPublicKey()!.VerifyData(
            Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), FromBase64Url(parts[2]),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), "the token signature does not verify against the certificate");
    }

    [Fact]
    public async Task A_self_signed_certificate_signs_tokens_that_verify_against_the_published_key()
    {
        using var cert = CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(2));
        await AssertServerSignsTokensWith(factory, cert.Path, cert.Password, cert.Public);
    }

    // ---------- refused certificates (checked at startup, Production rules) ----------

    private sealed class Env(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "IdentityServer";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private static InvalidOperationException StartupError(TestCertificate cert) => Assert.Throws<InvalidOperationException>(() =>
        new ServiceCollection().AddOpenIddictServer(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["TokenServer:SigningCertificatePath"] = cert.Path,
            ["TokenServer:SigningCertificatePassword"] = cert.Password,
            ["TokenServer:EncryptionKey"] = Convert.ToBase64String(new byte[32]) // test-only value
        }).Build(), new Env("Production")));

    [Fact]
    public void An_expired_certificate_is_refused_at_startup()
    {
        using var cert = CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-2), DateTimeOffset.UtcNow.AddDays(-1));
        Assert.Contains("expired", StartupError(cert).Message);
    }

    [Fact]
    public void A_certificate_without_its_private_key_is_refused_at_startup()
    {
        using var cert = CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(2), includePrivateKey: false);
        Assert.Contains("private key", StartupError(cert).Message);
    }

    [Fact]
    public void A_valid_certificate_is_accepted_in_production_without_the_in_memory_key_warning()
    {
        using var cert = CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(2));
        var services = new ServiceCollection().AddOpenIddictServer(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["TokenServer:SigningCertificatePath"] = cert.Path,
            ["TokenServer:SigningCertificatePassword"] = cert.Password,
            ["TokenServer:EncryptionKey"] = Convert.ToBase64String(new byte[32]) // test-only value
        }).Build(), new Env("Production"));

        Assert.Contains(services, d => d.ServiceType == typeof(SigningCertificateInfo));                        // feeds /health/ready
        Assert.DoesNotContain(services, d => d.ImplementationType?.Name == "EphemeralSigningKeyWarning");
    }

    // ---------- expiry monitoring ----------

    [Theory]
    [InlineData(365, HealthStatus.Healthy)]
    [InlineData(10, HealthStatus.Degraded)]   // inside the 30-day warning window
    [InlineData(-1, HealthStatus.Unhealthy)]
    public async Task Health_check_warns_before_the_signing_certificate_expires(int daysLeft, HealthStatus expected)
    {
        var provider = new ServiceCollection()
            .AddSingleton(new SigningCertificateInfo(DateTime.UtcNow.AddDays(daysLeft)))
            .BuildServiceProvider();

        var result = await new SigningCertificateHealthCheck(provider, TimeProvider.System).CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(expected, result.Status);
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] FromBase64Url(string value)
    {
        var s = value.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
    }
}
