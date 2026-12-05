using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace IdentityServer.Tests;

/// <summary>
/// Production sets AllowedHosts to the public host name. Every request, health checks included, must then carry that Host header,
/// so a local `curl http://127.0.0.1:5010/...` needs `-H "Host: [IDENTITY_HOSTNAME]"`.
/// </summary>
public class HostFilteringTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private HttpClient ClientFor(string allowedHosts) => factory.WithWebHostBuilder(builder =>
        builder.ConfigureAppConfiguration((_, config) =>
            config.AddInMemoryCollection(new Dictionary<string, string?> { ["AllowedHosts"] = allowedHosts }))).CreateClient();

    [Fact]
    public async Task A_request_with_an_unlisted_host_name_is_rejected_even_for_health_checks()
    {
        var response = await ClientFor("identity.example.com").GetAsync("/health/live"); // the test client sends Host: localhost

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task A_request_carrying_the_allowed_host_name_is_served()
    {
        var client = ClientFor("identity.example.com");
        var request = new HttpRequestMessage(HttpMethod.Get, "/health/live");
        request.Headers.Host = "identity.example.com";

        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task Listing_localhost_as_well_lets_local_probes_through()
    {
        var client = ClientFor("identity.example.com;localhost");

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/live")).StatusCode);
    }
}
