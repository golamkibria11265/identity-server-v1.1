using System.Net;
using System.Net.Http.Headers;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using IdentityServer.ResourceServer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace IdentityServer.Tests;

/// <summary>An API protected with the IdentityServer.ResourceServer library, validating tokens from the real (in-process) identity server.</summary>
public sealed class ResourceServerLibraryTests(ApiFactory factory) : IClassFixture<ApiFactory>, IAsyncLifetime
{
    private const string Audience = "https://crm.example.test";
    private IHost _api = null!;
    private HttpClient _apiClient = null!;
    private string _search = null!, _admin = null!;

    public async Task InitializeAsync()
    {
        _search = "crm.search" + ApiFactory.Unique();
        _admin = "crm.admin" + ApiFactory.Unique();
        foreach (var scope in new[] { _search, _admin })
        {
            Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeCommandService>()
                .CreateAsync(new SaveScopeRequest { Name = scope, Resources = [Audience] }))).Succeeded);
        }

        _api = await new HostBuilder().ConfigureWebHost(web => web
            .UseTestServer()
            .ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddIdentityServerResourceServer(o =>
                {
                    o.Authority = "http://localhost/"; // the in-process identity server derives its issuer from the request
                    o.Audience = Audience;
                    o.AllowInsecureAuthority = true;
                    o.BackchannelHandler = factory.Server.CreateHandler();
                });
                services.AddAuthorization(o =>
                {
                    o.AddScopePolicy("search", _search);
                    o.AddScopePolicy("admin", _admin);
                });
            })
            .Configure(app =>
            {
                app.UseRouting();
                app.UseAuthentication();
                app.UseAuthorization();
                app.UseEndpoints(e =>
                {
                    e.MapGet("/search", (HttpContext c) => Results.Ok(new { scopes = c.User.Scopes() })).RequireAuthorization("search");
                    e.MapGet("/admin", () => Results.Ok()).RequireAuthorization("admin");
                });
            })).StartAsync();
        _apiClient = _api.GetTestClient();
    }

    public async Task DisposeAsync()
    {
        _apiClient.Dispose();
        await _api.StopAsync();
        _api.Dispose();
    }

    private async Task<string> TokenAsync(params string[] scopes)
    {
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], scopes);
        return await factory.CreateClient().GetClientCredentialsTokenAsync(id, secret, string.Join(' ', scopes));
    }

    private Task<HttpResponseMessage> GetAsync(string path, string? token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        return _apiClient.SendAsync(request);
    }

    [Fact]
    public async Task A_token_with_the_right_audience_and_scope_is_accepted_offline()
    {
        var response = await GetAsync("/search", await TokenAsync(_search));

        Assert.True(response.StatusCode == HttpStatusCode.OK, string.Join(" ", response.Headers.WwwAuthenticate));
        Assert.Contains(_search, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task No_token_is_401_with_a_bearer_challenge()
    {
        var response = await GetAsync("/search", null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(response.Headers.WwwAuthenticate, h => h.Scheme == "Bearer");
    }

    [Fact]
    public async Task A_garbage_or_tampered_token_is_401()
    {
        var good = await TokenAsync(_search);
        var tampered = good[..^4] + (good.EndsWith("AAAA") ? "BBBB" : "AAAA");

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync("/search", "not-a-jwt")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync("/search", tampered)).StatusCode);
    }

    [Fact]
    public async Task A_valid_token_without_the_needed_scope_is_403_insufficient_scope_naming_it()
    {
        var response = await GetAsync("/admin", await TokenAsync(_search));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var challenge = string.Join(' ', response.Headers.WwwAuthenticate.Select(h => h.ToString()));
        Assert.Contains("insufficient_scope", challenge);
        Assert.Contains(_admin, challenge);
    }

    [Fact]
    public async Task A_token_for_another_audience_is_refused()
    {
        var other = "crm.other" + ApiFactory.Unique();
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeCommandService>()
            .CreateAsync(new SaveScopeRequest { Name = other, Resources = ["https://billing.example.test"] }))).Succeeded);

        var response = await GetAsync("/search", await TokenAsync(other));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("http://idp.example.test/", "api", false)] // plain http authority
    [InlineData("https://idp.example.test/", "", false)]   // no audience: would accept any API's tokens
    [InlineData("not a url", "api", false)]
    public void Unsafe_settings_fail_at_startup(string authority, string audience, bool insecure)
    {
        Assert.Throws<InvalidOperationException>(() => new ServiceCollection().AddIdentityServerResourceServer(o =>
        {
            o.Authority = authority;
            o.Audience = audience;
            o.AllowInsecureAuthority = insecure;
        }));
    }
}
