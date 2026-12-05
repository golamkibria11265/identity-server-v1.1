namespace IdentityServer.Application.Common;

/// <summary>
/// Login identifiers typed by people who failed to sign in are personal data (and are sometimes a password pasted into
/// the wrong box). Audit entries keep just enough to investigate an attack, never the full value.
/// </summary>
public static class IdentifierMasker
{
    public static string? Mask(string? identifier)
    {
        if (string.IsNullOrWhiteSpace(identifier))
        {
            return identifier;
        }

        var value = identifier.Trim();
        var at = value.IndexOf('@');
        if (at > 0)
        {
            // jane.doe@example.com -> j***@example.com  (the domain is useful, the mailbox is not)
            var domain = value[(at + 1)..];
            return domain.Length is > 0 and <= 100 && !domain.Any(char.IsWhiteSpace)
                ? $"{value[0]}***@{domain}"
                : $"{value[0]}***";
        }

        // +8801712345678 -> +88*********678 ; anything short or odd shows nothing but its length.
        if (value.Length <= 6)
        {
            return new string('*', value.Length);
        }
        var head = value.StartsWith('+') ? 3 : 2;
        var cap = Math.Min(value.Length, 32);
        return value[..head] + new string('*', cap - head - 3) + value[^3..];
    }
}
