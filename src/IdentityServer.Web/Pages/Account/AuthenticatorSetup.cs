using System.Text;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using QRCoder;

namespace IdentityServer.Web.Pages.Account;

/// <summary>
/// What a user needs to add this account to an authenticator app (RFC 6238 TOTP): the key to type in, the otpauth:// link
/// (Key URI Format) and the same link as a QR code to scan. The QR image is generated here and embedded as a data: URI, so the
/// secret is never sent to a third party and no script is needed (the page's CSP allows data: images only).
/// </summary>
public sealed record AuthenticatorSetup(string RawKey, string SharedKey, string AuthenticatorUri, string QrDataUri)
{
    private const string IssuerLabel = "Identity Server";

    /// <summary>
    /// Returns the setup for the user's current authenticator key, creating a key only when there is none. Never replaces an
    /// existing key: callers must not use this for an account whose two-step sign-in is already on.
    /// </summary>
    public static async Task<AuthenticatorSetup> LoadAsync(UserManager<AspNetUser> users, AspNetUser user)
    {
        var key = await users.GetAuthenticatorKeyAsync(user);
        if (string.IsNullOrEmpty(key))
        {
            await users.ResetAuthenticatorKeyAsync(user);
            key = await users.GetAuthenticatorKeyAsync(user);
        }
        return From(key!, user.Email ?? user.UserName ?? user.Id.ToString());
    }

    public static AuthenticatorSetup From(string rawKey, string account)
    {
        var shared = string.Join(' ', Enumerable.Range(0, (rawKey.Length + 3) / 4)
            .Select(i => rawKey.Substring(i * 4, Math.Min(4, rawKey.Length - i * 4)))).ToLowerInvariant();
        var uri = $"otpauth://totp/{Uri.EscapeDataString(IssuerLabel)}:{Uri.EscapeDataString(account)}" +
                  $"?secret={rawKey}&issuer={Uri.EscapeDataString(IssuerLabel)}&digits=6";
        return new AuthenticatorSetup(rawKey, shared, uri, ToQrDataUri(uri));
    }

    /// <summary>SVG QR code (error correction Q) as a data: URI.</summary>
    public static string ToQrDataUri(string content)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(content, QRCodeGenerator.ECCLevel.Q);
        var svg = new SvgQRCode(data).GetGraphic(6, "#000000", "#ffffff", drawQuietZones: true);
        return "data:image/svg+xml;base64," + Convert.ToBase64String(Encoding.UTF8.GetBytes(svg));
    }
}
