using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Clients;

namespace IdentityServer.Tests;

public class ClientRulesTests
{
    private static readonly IReadOnlySet<string> Known = new HashSet<string> { "openid", "offline_access", "read" };

    private static Error? Validate(string type, string[] grants, string[] redirects, string[] scopes, string[]? postLogout = null) =>
        ClientRules.Validate(type, grants, redirects, postLogout ?? [], scopes, Known);

    [Fact]
    public void Valid_confidential_service_client_passes() =>
        Assert.Null(Validate("confidential", ["client_credentials"], [], ["read"]));

    [Fact]
    public void Valid_public_spa_client_passes() =>
        Assert.Null(Validate("public", ["authorization_code", "refresh_token"], ["https://app.example.com/cb"], ["openid", "offline_access"]));

    [Fact]
    public void Public_client_cannot_use_client_credentials() =>
        Assert.NotNull(Validate("public", ["client_credentials"], [], ["read"]));

    [Fact]
    public void Authorization_code_requires_redirect_uri() =>
        Assert.NotNull(Validate("confidential", ["authorization_code"], [], ["openid"]));

    [Fact]
    public void Refresh_token_requires_offline_access() =>
        Assert.NotNull(Validate("confidential", ["authorization_code", "refresh_token"], ["https://a.example.com/cb"], ["openid"]));

    [Theory]
    [InlineData("http://evil.example.com/cb")]
    [InlineData("https://*.example.com/cb")]
    [InlineData("https://app.example.com/cb#fragment")]
    [InlineData("javascript:alert(1)")]
    [InlineData("/relative/path")]
    public void Unsafe_redirect_uris_are_rejected(string uri) =>
        Assert.NotNull(Validate("confidential", ["authorization_code"], [uri], ["openid"]));

    [Theory]
    [InlineData("http://localhost:5000/cb")]
    [InlineData("http://127.0.0.1:3000/cb")]
    [InlineData("https://app.example.com/cb")]
    public void Loopback_http_and_https_redirect_uris_are_allowed(string uri) =>
        Assert.Null(Validate("confidential", ["authorization_code"], [uri], ["openid"]));

    [Fact]
    public void Unknown_scope_and_grant_are_rejected()
    {
        Assert.NotNull(Validate("confidential", ["client_credentials"], [], ["does-not-exist"]));
        Assert.NotNull(Validate("confidential", ["implicit"], [], ["read"]));
    }

    [Fact]
    public void Unknown_client_type_is_rejected() =>
        Assert.NotNull(Validate("weird", ["client_credentials"], [], ["read"]));
}
