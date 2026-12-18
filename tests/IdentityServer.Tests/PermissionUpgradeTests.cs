using IdentityServer.Application.Abstractions;
using IdentityServer.Infrastructure.Seeding;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace IdentityServer.Tests;

public class PermissionUpgradeTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Fact]
    public async Task Applications_registered_under_openiddict_5_get_the_current_endpoint_permission_names()
    {
        var (clientId, _) = await factory.RegisterClientAsync(["authorization_code", "refresh_token"], ["openid", "offline_access"], [AuthHelpers.CallbackUri]);

        var permissions = await factory.WithServiceAsync(async sp =>
        {
            var manager = sp.GetRequiredService<IOpenIddictApplicationManager>();
            var application = (await manager.FindByClientIdAsync(clientId))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await manager.PopulateAsync(descriptor, application);
            descriptor.Permissions.Remove(OpenIddictConstants.Permissions.Endpoints.EndSession);
            descriptor.Permissions.Add("ept:logout"); // what a 5.x registration stored
            await manager.UpdateAsync(application, descriptor);

            var seeder = sp.GetServices<IDataSeeder>().OfType<OpenIddictPermissionUpgradeSeeder>().Single();
            await seeder.SeedAsync(CancellationToken.None);
            await seeder.SeedAsync(CancellationToken.None); // idempotent

            return await manager.GetPermissionsAsync((await manager.FindByClientIdAsync(clientId))!);
        });

        Assert.Contains(OpenIddictConstants.Permissions.Endpoints.EndSession, permissions);
        Assert.DoesNotContain("ept:logout", permissions);
        Assert.Equal(permissions.Distinct().Count(), permissions.Length);
    }
}
