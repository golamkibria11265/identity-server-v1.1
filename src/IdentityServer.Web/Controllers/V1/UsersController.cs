using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;

namespace IdentityServer.Web.Controllers.V1;

[Route("api/v1/users")]
public sealed class UsersController(
    IUserQueryService queries,
    IUserCommandService commands,
    IUserRoleService roles,
    IPasswordService passwords) : UserAdminApiController
{
    [HttpGet]
    public async Task<ActionResult<PagedResult<UserDto>>> List([FromQuery] int page = 1, [FromQuery] int pageSize = 25, [FromQuery] string? search = null, CancellationToken ct = default) =>
        Ok(await queries.ListAsync(new PageRequest(page, pageSize, search), ct));

    [HttpGet("{id:long}")]
    public async Task<IActionResult> Get(long id, CancellationToken ct) => Respond(await queries.GetByIdAsync(id, ct));

    /// <summary>
    /// Find a user by the mobile number they sign in with. POST with the number in the body: a phone number in the URL would be
    /// written to proxy/access logs and browser history (personal data in logs).
    /// </summary>
    [HttpPost("lookup")]
    public async Task<IActionResult> Lookup([FromBody] UserLookupRequest request, CancellationToken ct) =>
        Respond(await queries.GetByMobileAsync(request.MobileNumber, ct));

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateUserRequest request, CancellationToken ct) =>
        Respond(await commands.CreateAsync(request, ct), user => CreatedAtAction(nameof(Get), new { id = user.Id }, user));

    [HttpPut("{id:long}")]
    public async Task<IActionResult> Update(long id, [FromBody] UpdateUserRequest request, CancellationToken ct) =>
        Respond(await commands.UpdateAsync(id, request, ct));

    [HttpPut("{id:long}/status")]
    public async Task<IActionResult> SetStatus(long id, [FromBody] SetStatusRequest request, CancellationToken ct) =>
        Respond(await commands.SetActiveAsync(id, request.IsActive, ct));

    [HttpPost("{id:long}/unlock")]
    public async Task<IActionResult> Unlock(long id, CancellationToken ct) => Respond(await commands.UnlockAsync(id, ct));

    /// <summary>Lost authenticator: the user must enrol a new one at next sign-in. Revokes their sessions.</summary>
    [HttpPost("{id:long}/mfa/reset")]
    public async Task<IActionResult> ResetMfa(long id, CancellationToken ct) => Respond(await commands.ResetMfaAsync(id, ct));

    [HttpPut("{id:long}/roles")]
    public async Task<IActionResult> SetRoles(long id, [FromBody] SetRolesRequest request, CancellationToken ct) =>
        Respond(await roles.SetRolesAsync(id, request.Roles, ct));

    [HttpPost("{id:long}/password")]
    public async Task<IActionResult> ResetPassword(long id, [FromBody] ResetPasswordRequest request, CancellationToken ct) =>
        Respond(await passwords.AdminResetAsync(id, request, ct));

    [HttpDelete("{id:long}")]
    public async Task<IActionResult> Delete(long id, CancellationToken ct) => Respond(await commands.DeleteAsync(id, ct));
}
