using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace IdentityServer.Infrastructure.Security;

/// <summary>
/// Creates the self-signed RSA PFX files (token signing, data-protection key ring) when they are missing and
/// <c>Security:GenerateMissingCertificates</c> is on. Self-signed is fine for both: no third party ever validates them.
/// An existing file is never touched.
/// </summary>
public static class SelfSignedCertificates
{
    public const string GenerateSetting = "Security:GenerateMissingCertificates";

    /// <summary>Resolves a configured path (relative paths are relative to <paramref name="contentRoot"/>).</summary>
    public static string Resolve(string path, string contentRoot) =>
        Path.IsPathRooted(path) ? path : Path.GetFullPath(Path.Combine(contentRoot, path));

    /// <summary>Creates <paramref name="path"/> if it does not exist. Returns true when a new file was written.</summary>
    public static bool EnsureExists(string path, string? password, string subject, X509KeyUsageFlags usage, int years = 2)
    {
        if (File.Exists(path))
        {
            return false;
        }
        if (string.IsNullOrWhiteSpace(password))
        {
            throw new InvalidOperationException(
                $"'{path}' does not exist and cannot be generated: its password setting is empty. Set a strong password " +
                "(it protects the new .pfx) or disable Security:GenerateMissingCertificates and supply the certificate yourself.");
        }

        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        using var rsa = RSA.Create(3072);
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, critical: true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(years));
        var pfx = certificate.Export(X509ContentType.Pfx, password);

        // Write to a temporary name, then move: a crash never leaves a half-written key, and when two instances start together
        // only one wins (the other sees the file and uses it).
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(temp, pfx);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            try
            {
                File.Move(temp, path);
                return true;
            }
            catch (IOException) when (File.Exists(path))
            {
                return false;
            }
        }
        finally
        {
            if (File.Exists(temp))
            {
                File.Delete(temp);
            }
        }
    }
}
