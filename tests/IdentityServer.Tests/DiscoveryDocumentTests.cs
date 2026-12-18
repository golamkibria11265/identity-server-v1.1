using System.Text.Json;

namespace IdentityServer.Tests;

/// <summary>Characterizes the published OIDC discovery document so a library upgrade can only ADD to it.</summary>
public class DiscoveryDocumentTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private async Task<JsonElement> DiscoveryAsync() =>
        await (await _client.GetAsync("/.well-known/openid-configuration")).ReadJsonAsync();

    private static string[] Strings(JsonElement document, string name) =>
        document.GetProperty(name).EnumerateArray().Select(e => e.GetString()!).ToArray();

    [Fact]
    public async Task Pkce_is_S256_only()
    {
        Assert.Equal(["S256"], Strings(await DiscoveryAsync(), "code_challenge_methods_supported"));
    }

    [Fact]
    public async Task Only_the_intended_grants_are_advertised()
    {
        var grants = Strings(await DiscoveryAsync(), "grant_types_supported");

        Assert.Contains("authorization_code", grants);
        Assert.Contains("client_credentials", grants);
        Assert.Contains("refresh_token", grants);
        Assert.Contains("urn:ietf:params:oauth:grant-type:device_code", grants);
        Assert.DoesNotContain("password", grants);
        Assert.DoesNotContain("implicit", grants);
    }

    [Fact]
    public async Task Back_channel_logout_is_advertised()
    {
        var document = await DiscoveryAsync();

        Assert.True(document.GetProperty("backchannel_logout_supported").GetBoolean());
        Assert.True(document.GetProperty("backchannel_logout_session_supported").GetBoolean());
    }

    [Theory]
    [InlineData("jwks_uri")]
    [InlineData("token_endpoint")]
    [InlineData("authorization_endpoint")]
    [InlineData("introspection_endpoint")]
    [InlineData("revocation_endpoint")]
    [InlineData("userinfo_endpoint")]
    [InlineData("end_session_endpoint")]
    [InlineData("device_authorization_endpoint")]
    public async Task Core_endpoints_are_published(string name)
    {
        Assert.False(string.IsNullOrEmpty((await DiscoveryAsync()).GetProperty(name).GetString()));
    }

    [Fact]
    public async Task Signing_keys_are_published_and_none_is_symmetric()
    {
        var document = await DiscoveryAsync();
        var jwks = await (await _client.GetAsync(new Uri(document.GetProperty("jwks_uri").GetString()!).PathAndQuery)).ReadJsonAsync();

        var keys = jwks.GetProperty("keys").EnumerateArray().ToList();
        Assert.NotEmpty(keys);
        Assert.All(keys, key => Assert.NotEqual("oct", key.GetProperty("kty").GetString()));
    }
}
