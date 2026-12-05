using System.Net;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace IdentityServer.Tests;

/// <summary>PCI-DSS 8.2.8: an idle sign-in session ends after 15 minutes; an active one keeps going.</summary>
public class SessionIdleTimeoutTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private sealed class ManualClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public void Advance(TimeSpan by) => _now += by;
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private (Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> App, ManualClock Clock) WithClock()
    {
        var clock = new ManualClock(DateTimeOffset.UtcNow);
        var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(services =>
        {
            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(clock);
        }));
        return (app, clock);
    }

    [Fact]
    public async Task An_admin_session_idle_for_more_than_15_minutes_must_sign_in_again()
    {
        var (app, clock) = WithClock();
        using var _ = app;
        var browser = await app.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/admin")).StatusCode);

        clock.Advance(TimeSpan.FromMinutes(16));

        var after = await browser.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode);
        Assert.Contains("/Account/Login", after.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task An_active_session_is_renewed_and_outlives_the_idle_window()
    {
        var (app, clock) = WithClock();
        using var _ = app;
        var browser = await app.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);

        // Activity every 10 minutes for 40 minutes: never 15 minutes idle, so the session must survive.
        for (var i = 0; i < 4; i++)
        {
            clock.Advance(TimeSpan.FromMinutes(10));
            Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/admin")).StatusCode);
        }
    }

    [Fact]
    public void The_default_idle_limit_is_15_minutes()
    {
        Assert.Equal(15, new IdentityServer.Application.Configuration.SecurityOptions().SessionIdleMinutes);
    }
}
