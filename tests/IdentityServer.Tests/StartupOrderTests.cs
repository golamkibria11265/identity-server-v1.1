using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace IdentityServer.Tests;

public class StartupOrderTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Fact]
    public void Migrations_and_seeding_start_before_data_protection_reads_its_key_ring_from_the_database()
    {
        // Hosted services start in the order they are registered; resolving them lists them in that order.
        var order = factory.Services.GetServices<IHostedService>().Select(s => s.GetType().Name).ToList();

        var initializer = order.IndexOf("StartupInitializer");
        var dataProtection = order.IndexOf("DataProtectionHostedService");

        Assert.True(initializer >= 0, "StartupInitializer is not registered: " + string.Join(", ", order));
        Assert.True(dataProtection >= 0, "DataProtectionHostedService not found, so this test no longer proves anything: " + string.Join(", ", order));
        Assert.True(initializer < dataProtection,
            "On a new database the key ring would be read before the DataProtectionKeys table exists. Order: " + string.Join(", ", order));
    }
}
