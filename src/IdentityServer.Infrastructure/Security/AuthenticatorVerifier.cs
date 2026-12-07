using System.Security.Cryptography;
using System.Text;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Configuration;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace IdentityServer.Infrastructure.Security;

/// <summary>
/// RFC 6238 TOTP check with one-time use. ASP.NET Identity's own verifier accepts the same code again for as long as its time
/// window lasts; this one records the time step of every accepted code (AspNetUser.LastTotpStep) and refuses that step and every
/// older one afterwards. Two requests racing with the same code cannot both win: the second save fails on the concurrency stamp.
/// </summary>
internal sealed class AuthenticatorVerifier(
    UserManager<AspNetUser> users,
    IOptions<SecurityOptions> options,
    TimeProvider clock) : IAuthenticatorVerifier
{
    private const int StepSeconds = 30;
    private const int Digits = 6;

    public async Task<bool> VerifyAsync(long userId, string code, CancellationToken ct = default)
    {
        var digits = new string((code ?? string.Empty).Where(char.IsDigit).ToArray());
        if (digits.Length != Digits)
        {
            return false;
        }
        var user = await users.FindByIdAsync(userId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        var key = user is null ? null : await users.GetAuthenticatorKeyAsync(user);
        if (user is null || string.IsNullOrEmpty(key))
        {
            return false;
        }

        var secret = Base32.Decode(key);
        var now = clock.GetUtcNow().ToUnixTimeSeconds() / StepSeconds;
        var window = options.Value.TotpWindowSteps;
        var presented = Encoding.ASCII.GetBytes(digits);
        long? matched = null;
        for (var step = now - window; step <= now + window; step++) // every step is checked: timing reveals nothing
        {
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Compute(secret, step)), presented))
            {
                matched = step;
            }
        }
        if (matched is null || (user.LastTotpStep is { } last && matched <= last))
        {
            return false; // wrong code, or a code (or an older one) that was already used
        }

        user.LastTotpStep = matched;
        var saved = await users.UpdateAsync(user);
        return saved.Succeeded; // a concurrent use of the same code changed the stamp first: this one is refused
    }

    private static string Compute(byte[] secret, long step)
    {
        Span<byte> counter = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, step);
        var hash = HMACSHA1.HashData(secret, counter);
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        return (binary % 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
    }
}

internal static class Base32
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static byte[] Decode(string input)
    {
        var bits = 0;
        var value = 0;
        var output = new List<byte>(input.Length * 5 / 8);
        foreach (var c in input.TrimEnd('=').ToUpperInvariant())
        {
            var index = Alphabet.IndexOf(c);
            if (index < 0)
            {
                continue; // spaces and dashes in a hand-typed key
            }
            value = (value << 5) | index;
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)((value >> (bits - 8)) & 0xFF));
                bits -= 8;
            }
        }
        return output.ToArray();
    }
}
