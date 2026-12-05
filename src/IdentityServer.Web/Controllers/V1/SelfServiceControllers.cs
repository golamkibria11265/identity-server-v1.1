using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using OpenIddict.Abstractions;

namespace IdentityServer.Web.Controllers.V1;

/// <summary>The signed-in end user managing their own account (user tokens only; client tokens get 403).</summary>
[Route("api/v1/me")]
[Authorize(Policy = AppPolicies.AuthenticatedUser)]
public sealed class MeController(IUserQueryService queries, IProfileService profiles, IPasswordService passwords) : V1ApiController
{
    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken ct) =>
        CurrentUserId() is { } id ? Respond(await queries.GetByIdAsync(id, ct)) : Forbidden();

    [HttpPut]
    public async Task<IActionResult> Update([FromBody] UpdateProfileRequest request, CancellationToken ct) =>
        CurrentUserId() is { } id ? Respond(await profiles.UpdateAsync(id, request, ct)) : Forbidden();

    [HttpPost("password")]
    [EnableRateLimiting(AppPolicies.AuthRateLimit)]
    public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequest request, CancellationToken ct) =>
        CurrentUserId() is { } id ? Respond(await passwords.ChangeAsync(id, request, ct)) : Forbidden();

    private long? CurrentUserId() => TokenPrincipal.UserId(User); // null for service tokens, whatever their client id

    private IActionResult Forbidden() => ToProblem(ResultErrors.Forbidden("This endpoint requires a user access token."));
}

/// <summary>Anonymous password-recovery flow for end users of any registered application.</summary>
[Route("api/v1/password")]
[AllowAnonymous]
[EnableRateLimiting(AppPolicies.AuthRateLimit)]
public sealed class PasswordController(IPasswordService passwords) : V1ApiController
{
    /// <summary>Always answers 202 so callers cannot discover which identifiers are registered.</summary>
    [HttpPost("forgot")]
    public async Task<IActionResult> Forgot([FromBody] ForgotPasswordRequest request, CancellationToken ct)
    {
        await passwords.RequestResetAsync(request, ct);
        return Accepted();
    }

    [HttpPost("reset")]
    public async Task<IActionResult> Reset([FromBody] CompletePasswordResetRequest request, CancellationToken ct) =>
        Respond(await passwords.CompleteResetAsync(request, ct));
}
