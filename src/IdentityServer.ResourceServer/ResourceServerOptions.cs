namespace IdentityServer.ResourceServer;

/// <summary>What a resource server (API, MCP server) must know to trust tokens from the identity server.</summary>
public sealed class ResourceServerOptions
{
    /// <summary>The identity server's issuer URL, exactly as in its discovery document (for example https://[IDENTITY_SERVER_HOST]/). Required.</summary>
    public string Authority { get; set; } = string.Empty;

    /// <summary>This API's audience: the resource name registered on its scopes. Tokens for other audiences are refused. Required.</summary>
    public string Audience { get; set; } = string.Empty;

    /// <summary>Allowed difference between clocks. Keep small: it extends every token's life by this much.</summary>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Plain HTTP for the discovery request is refused unless this is set, which is meant for local development only.</summary>
    public bool AllowInsecureAuthority { get; set; }

    /// <summary>Used by tests to reach an in-process identity server instead of the network.</summary>
    public HttpMessageHandler? BackchannelHandler { get; set; }

    internal void Validate()
    {
        if (!Uri.TryCreate(Authority, UriKind.Absolute, out var uri))
        {
            throw new InvalidOperationException("ResourceServer:Authority must be the identity server's absolute issuer URL.");
        }
        if (uri.Scheme != Uri.UriSchemeHttps && !AllowInsecureAuthority)
        {
            throw new InvalidOperationException("ResourceServer:Authority must use https (set AllowInsecureAuthority only for local development).");
        }
        if (string.IsNullOrWhiteSpace(Audience))
        {
            throw new InvalidOperationException("ResourceServer:Audience is required: without it any token for any API would be accepted.");
        }
    }
}
