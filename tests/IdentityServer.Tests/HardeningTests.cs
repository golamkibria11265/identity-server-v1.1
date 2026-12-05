using System.Net;
using System.Text.RegularExpressions;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Web.Middleware;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;

namespace IdentityServer.Tests;

public partial class HardeningTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    // ---------- identifiers in the audit log ----------

    [Theory]
    [InlineData("jane.doe@example.com", "j***@example.com")]
    [InlineData("+8801712345678", "+88********678")]
    [InlineData("01712345678", "01******678")]
    [InlineData("abc", "***")]
    public void Identifiers_are_masked(string input, string expected) => Assert.Equal(expected, IdentifierMasker.Mask(input));

    [Fact]
    public void A_password_typed_into_the_identifier_box_is_not_kept_in_full()
    {
        const string typedPassword = "Correct-Horse-Battery-Staple-9!";
        var masked = IdentifierMasker.Mask(typedPassword)!;
        Assert.DoesNotContain(typedPassword, masked);
        Assert.DoesNotContain("Horse", masked);
    }

    [Fact]
    public async Task A_failed_sign_in_for_an_unknown_account_does_not_store_the_typed_identifier()
    {
        var ghost = $"ghost-{ApiFactory.Unique()}@nowhere.test";

        var (_, response) = await factory.TryBrowserLoginAsync(ghost, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode); // form re-shown, no session

        var entries = await factory.WithServiceAsync(sp => sp.GetRequiredService<IAuditReader>()
            .QueryAsync(new AuditQuery(Action: "auth.login.failure", PageSize: 200)));
        Assert.DoesNotContain(entries.Items, e => e.Target == ghost || e.ActorId == ghost);
        Assert.Contains(entries.Items, e => e.Target == $"{ghost[0]}***@nowhere.test");
    }

    // ---------- login timing ----------

    [Fact]
    public async Task An_unknown_account_still_pays_the_cost_of_a_password_check_but_a_real_one_does_not_pay_twice()
    {
        CountingGuard.Calls = 0;
        using var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(services =>
        {
            services.RemoveAll<ICredentialTimingGuard>();
            services.AddScoped<ICredentialTimingGuard, CountingGuard>();
        }));
        var user = await factory.CreateUserAsync();

        await app.TryBrowserLoginAsync($"nobody-{ApiFactory.Unique()}@nowhere.test", ApiFactory.StrongPassword);
        Assert.Equal(1, CountingGuard.Calls);

        await app.TryBrowserLoginAsync(user.Email, "Wrong-Passw0rd!1"); // Identity already hashes here
        Assert.Equal(1, CountingGuard.Calls);
    }

    private sealed class CountingGuard : ICredentialTimingGuard
    {
        public static int Calls;
        public void Equalize(string? password) => Interlocked.Increment(ref Calls);
    }

    // ---------- proxy configuration ----------

    [Fact]
    public async Task An_untrusted_forwarded_for_header_is_reported_once()
    {
        var logger = new CapturingLogger<UntrustedProxyWarningMiddleware>();
        var middleware = new UntrustedProxyWarningMiddleware(_ => Task.CompletedTask, logger);

        for (var i = 0; i < 3; i++)
        {
            var context = new DefaultHttpContext();
            context.Request.Headers["X-Forwarded-For"] = "203.0.113.7";
            await middleware.InvokeAsync(context);
        }
        await middleware.InvokeAsync(new DefaultHttpContext()); // no header: nothing to report

        Assert.Equal(1, logger.Warnings);
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public int Warnings;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Warning) Warnings++;
        }
    }

    // ---------- application edit form after a failure ----------

    [Fact]
    public async Task A_rejected_edit_of_a_public_application_still_shows_its_id_and_type()
    {
        var (clientId, _) = await factory.RegisterClientAsync(["authorization_code"], ["openid"], ["https://app.example.com/cb"], ClientKind.Public);
        var browser = await factory.BrowserLoginAsync(ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword);
        var page = $"/admin/clients/edit/{clientId}";

        var html = await (await browser.GetAsync(page)).Content.ReadAsStringAsync();
        var formStart = Regex.Match(html, "<form[^>]*method=\"post\"[^>]*class=\"card\"[^>]*>");
        var inner = html[formStart.Index..html.IndexOf("</form>", formStart.Index, StringComparison.Ordinal)];
        var token = Regex.Match(inner, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        var action = WebUtility.HtmlDecode(Regex.Match(formStart.Value, "action=\"([^\"]*)\"").Groups[1].Value);

        // A public client may not use client_credentials: the service rejects this save.
        var response = await browser.PostAsync(new Uri(new Uri("http://localhost" + page), action).PathAndQuery, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token, ["Input.DisplayName"] = "Edited",
            ["Input.GrantTypes"] = "client_credentials", ["Input.Scopes"] = "openid"
        }));
        var result = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("class=\"alert err\"", result);
        Assert.Contains($"value=\"{clientId}\"", result);          // the read-only id is shown again
        Assert.DoesNotContain("Rotate secret", result);            // a public client has no secret to rotate
    }
}
