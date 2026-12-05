using System.Text.RegularExpressions;

namespace IdentityServer.Application.Common;

/// <summary>
/// Detects template values such as [IDENTITY_HOSTNAME] that were copied from the deployment examples and never replaced,
/// so the server can say so plainly instead of failing with a parser exception or serving a broken configuration.
/// </summary>
public static partial class Placeholders
{
    public static bool Contains(string? value) => !string.IsNullOrEmpty(value) && Pattern().IsMatch(value);

    [GeneratedRegex(@"\[[A-Z][A-Z0-9_]*\]")]
    private static partial Regex Pattern();
}
