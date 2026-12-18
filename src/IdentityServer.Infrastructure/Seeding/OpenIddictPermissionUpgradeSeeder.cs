using IdentityServer.Application.Abstractions;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Infrastructure.Seeding;

/// <summary>
/// Upgrade for applications registered by earlier versions: OpenIddict 6+ renamed two endpoint permissions
/// (<c>ept:logout</c> became <c>ept:end_session</c>, <c>ept:device</c> became <c>ept:device_authorization</c>), and every
/// authorization-code client may now use the pushed authorization endpoint (RFC 9126; only clients with the requirement MUST).
/// Without the renames those clients would be refused at sign-out or the device flow. Safe to run on every start: nothing
/// changes once rewritten.
/// </summary>
internal sealed class OpenIddictPermissionUpgradeSeeder(IOpenIddictApplicationManager applications, ILogger<OpenIddictPermissionUpgradeSeeder> logger) : IDataSeeder
{
    private static readonly IReadOnlyDictionary<string, string> Renamed = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["ept:logout"] = Permissions.Endpoints.EndSession,
        ["ept:device"] = Permissions.Endpoints.DeviceAuthorization
    };

    private const string AuthorizationCodeGrant = Permissions.Prefixes.GrantType + GrantTypes.AuthorizationCode;

    public int Order => 50;

    public async Task SeedAsync(CancellationToken ct)
    {
        var all = new List<object>();
        await foreach (var application in applications.ListAsync(count: null, offset: null, ct))
        {
            all.Add(application);
        }

        var updated = 0;
        foreach (var application in all)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application, ct);

            var changed = false;
            foreach (var old in descriptor.Permissions.Where(Renamed.ContainsKey).ToList())
            {
                descriptor.Permissions.Remove(old);
                descriptor.Permissions.Add(Renamed[old]);
                changed = true;
            }
            if (descriptor.Permissions.Contains(AuthorizationCodeGrant) && descriptor.Permissions.Add(Permissions.Endpoints.PushedAuthorization))
            {
                changed = true;
            }
            if (!changed)
            {
                continue;
            }
            await applications.UpdateAsync(application, descriptor, ct);
            updated++;
        }
        if (updated > 0)
        {
            logger.LogInformation("Upgraded the endpoint permissions of {Count} application(s) to the current names.", updated);
        }
    }
}
