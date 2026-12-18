using OpenIddict.Abstractions;

namespace IdentityServer.Web.OAuth;

/// <summary>
/// RFC 8707 resource indicators. The audience of a token always comes from the resources of the granted scopes; the "resource"
/// parameter may only ask for one of those (invalid_target otherwise), never widen it.
/// </summary>
internal static class ResourceIndicators
{
    public static bool AreAllowed(OpenIddictRequest request, IEnumerable<string> allowedResources)
    {
        var requested = request.Resources;
        if (requested is not { IsDefaultOrEmpty: false } list)
        {
            return true;
        }
        var allowed = allowedResources.ToHashSet(StringComparer.Ordinal);
        return list.All(resource => resource is not null && allowed.Contains(resource));
    }

    public const string Description = "The requested resource does not belong to any of the granted scopes.";
}
