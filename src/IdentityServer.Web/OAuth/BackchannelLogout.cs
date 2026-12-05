using System.Security.Claims;
using System.Text.Json;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Web.OAuth;

/// <summary>OIDC Back-Channel Logout 1.0: single sign-out across every application a browser session signed in to.</summary>
public interface IBackchannelLogout
{
    /// <summary>Records that session <paramref name="sessionId"/> signed in to <paramref name="clientId"/>; returns the authorization id to link tokens to.</summary>
    Task<string> TrackAsync(ClaimsPrincipal principal, string clientId, string subject, string sessionId, CancellationToken ct);

    /// <summary>Revokes everything issued in this browser session and POSTs a signed logout token to each application that registered a back-channel URI.</summary>
    Task EndSessionAsync(ClaimsPrincipal sessionUser, CancellationToken ct);
}

internal sealed class BackchannelLogoutService(
    IOpenIddictApplicationManager applications,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    IOptionsMonitor<OpenIddictServerOptions> serverOptions,
    IHttpClientFactory httpClients,
    IHttpContextAccessor http,
    IAuditWriter audit,
    TimeProvider clock,
    ILogger<BackchannelLogoutService> logger) : IBackchannelLogout
{
    public const string HttpClientName = "backchannel-logout";
    private const string SessionProperty = "sid";
    private const string LogoutEvent = "http://schemas.openid.net/event/backchannel-logout";

    public async Task<string> TrackAsync(ClaimsPrincipal principal, string clientId, string subject, string sessionId, CancellationToken ct)
    {
        var application = await applications.FindByClientIdAsync(clientId, ct)
                          ?? throw new InvalidOperationException($"Unknown client '{clientId}'.");
        var descriptor = new OpenIddictAuthorizationDescriptor
        {
            ApplicationId = await applications.GetIdAsync(application, ct),
            CreationDate = clock.GetUtcNow(),
            Principal = principal,
            Status = Statuses.Valid,
            Subject = subject,
            Type = AuthorizationTypes.AdHoc
        };
        descriptor.Scopes.UnionWith(principal.GetScopes());
        descriptor.Properties[SessionProperty] = JsonSerializer.SerializeToElement(sessionId);

        var authorization = await authorizations.CreateAsync(descriptor, ct);
        return (await authorizations.GetIdAsync(authorization, ct))!;
    }

    public async Task EndSessionAsync(ClaimsPrincipal sessionUser, CancellationToken ct)
    {
        var sessionId = sessionUser.FindFirst(AppClaims.SessionId)?.Value;
        var subject = sessionUser.FindFirst(Claims.Subject)?.Value;
        if (sessionId is null || subject is null)
        {
            return; // not a signed-in session (or one started before sessions had ids)
        }

        // Materialise first: revoking while a database reader is open over the same set is not allowed.
        var all = new List<object>();
        await foreach (var authorization in authorizations.FindBySubjectAsync(subject, ct))
        {
            all.Add(authorization);
        }

        var notify = new Dictionary<string, Uri>(StringComparer.Ordinal);
        foreach (var authorization in all)
        {
            var properties = await authorizations.GetPropertiesAsync(authorization, ct);
            if (!properties.TryGetValue(SessionProperty, out var sid) || sid.ValueKind != JsonValueKind.String || sid.GetString() != sessionId)
            {
                continue; // another browser session of the same user: untouched
            }

            await RevokeAsync(authorization, ct);

            if (await authorizations.GetApplicationIdAsync(authorization, ct) is { } applicationId
                && await applications.FindByIdAsync(applicationId, ct) is { } application
                && await BackchannelUriAsync(application, ct) is { } uri)
            {
                notify[(await applications.GetClientIdAsync(application, ct))!] = uri;
            }
        }

        if (notify.Count == 0)
        {
            return;
        }
        var issuer = Issuer();
        foreach (var (clientId, uri) in notify) // sequential: each result is audited through the request's DbContext
        {
            await NotifyAsync(issuer, clientId, uri, subject, sessionId, ct);
        }
    }

    private async Task RevokeAsync(object authorization, CancellationToken ct)
    {
        await authorizations.TryRevokeAsync(authorization, ct);
        if (await authorizations.GetIdAsync(authorization, ct) is not { } authorizationId)
        {
            return;
        }
        var linked = new List<object>();
        await foreach (var token in tokens.FindByAuthorizationIdAsync(authorizationId, ct))
        {
            linked.Add(token);
        }
        foreach (var token in linked)
        {
            await tokens.TryRevokeAsync(token, ct);
        }
    }

    private async Task<Uri?> BackchannelUriAsync(object application, CancellationToken ct)
    {
        var properties = await applications.GetPropertiesAsync(application, ct);
        return properties.TryGetValue(ClientProperties.BackchannelLogoutUri, out var value)
               && value.ValueKind == JsonValueKind.String
               && Uri.TryCreate(value.GetString(), UriKind.Absolute, out var uri)
            ? uri
            : null;
    }

    private async Task NotifyAsync(Uri issuer, string clientId, Uri target, string subject, string sessionId, CancellationToken ct)
    {
        try
        {
            var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["logout_token"] = CreateLogoutToken(issuer, clientId, subject, sessionId) });
            using var response = await httpClients.CreateClient(HttpClientName).PostAsync(target, content, ct);
            await audit.WriteAsync("auth.backchannel_logout", response.IsSuccessStatusCode, clientId, $"status={(int)response.StatusCode}", ct: ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            // A down application must never stop the user from signing out; its tokens are already revoked.
            logger.LogWarning(ex, "Back-channel logout to client {ClientId} failed", clientId);
            await audit.WriteAsync("auth.backchannel_logout", false, clientId, ex.GetType().Name, ct: ct);
        }
    }

    /// <summary>OIDC Back-Channel Logout 1.0 §2.4 logout token: signed JWT, typ logout+jwt, events claim, sub + sid, never a nonce.</summary>
    private string CreateLogoutToken(Uri issuer, string clientId, string subject, string sessionId)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer.AbsoluteUri,
            Audience = clientId,
            IssuedAt = now,
            Expires = now.AddMinutes(2),
            TokenType = "logout+jwt",
            SigningCredentials = serverOptions.CurrentValue.SigningCredentials.First(),
            Claims = new Dictionary<string, object>
            {
                [Claims.Subject] = subject,
                [AppClaims.SessionId] = sessionId,
                [Claims.JwtId] = Guid.NewGuid().ToString("N"),
                ["events"] = new Dictionary<string, object> { [LogoutEvent] = new Dictionary<string, object>() }
            }
        });
    }

    /// <summary>The same issuer the ID tokens carry: the configured one, or this request's base address.</summary>
    private Uri Issuer()
    {
        if (serverOptions.CurrentValue.Issuer is { } configured)
        {
            return configured;
        }
        var request = http.HttpContext!.Request;
        return new Uri($"{request.Scheme}://{request.Host}{request.PathBase}/", UriKind.Absolute);
    }
}
