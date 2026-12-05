using System.Security.Cryptography;
using System.Text;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Configuration;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace IdentityServer.Web.Controllers.Connect;

/// <summary>
/// RFC 7591 dynamic client registration. Returns 404 unless Registration:Enabled, so a disabled server does not even reveal it.
/// Errors use the RFC 7591 {error, error_description} shape, not problem details.
/// </summary>
[ApiExplorerSettings(IgnoreApi = true)]
[EnableRateLimiting(AppPolicies.AuthRateLimit)]
[AllowAnonymous]
public sealed class RegistrationController(IDynamicClientRegistration registration, IOptions<RegistrationOptions> options) : ControllerBase
{
    [HttpPost("~/" + ProtocolEndpoints.Registration), IgnoreAntiforgeryToken]
    public async Task<IActionResult> Register([FromBody] DynamicClientRegistrationRequest? request, CancellationToken ct)
    {
        var settings = options.Value;
        if (!settings.Enabled)
        {
            return NotFound();
        }
        if (!string.IsNullOrEmpty(settings.InitialAccessToken) && !CarriesInitialAccessToken(settings.InitialAccessToken))
        {
            Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
            return Unauthorized();
        }
        if (request is null)
        {
            return RegistrationError(RegistrationErrors.InvalidClientMetadata, "The body must be a JSON client metadata document (RFC 7591).");
        }

        var result = await registration.RegisterAsync(request, ct);
        return result.Succeeded
            ? StatusCode(StatusCodes.Status201Created, result.Value)
            : RegistrationError(result.Error!.Code, result.Error.Message);
    }

    private static ObjectResult RegistrationError(string code, string description) =>
        new(new Dictionary<string, string> { ["error"] = code, ["error_description"] = description }) { StatusCode = StatusCodes.Status400BadRequest };

    /// <summary>Constant-time comparison: response timing must not reveal how much of the token was right.</summary>
    private bool CarriesInitialAccessToken(string expected)
    {
        const string prefix = "Bearer ";
        var header = Request.Headers.Authorization.ToString();
        if (!header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(header[prefix.Length..].Trim()), Encoding.UTF8.GetBytes(expected));
    }
}
