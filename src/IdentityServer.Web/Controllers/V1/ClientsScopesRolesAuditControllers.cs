using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;

namespace IdentityServer.Web.Controllers.V1;

/// <summary>Applications (OAuth clients) that authenticate against this identity server.</summary>
[Route("api/v1/clients")]
public sealed class ClientsController(IClientQueryService queries, IClientCommandService commands) : AdminApiController
{
    [HttpGet]
    public async Task<ActionResult<PagedResult<ClientDto>>> List([FromQuery] int page = 1, [FromQuery] int pageSize = 25, [FromQuery] string? search = null, CancellationToken ct = default) =>
        Ok(await queries.ListAsync(new PageRequest(page, pageSize, search), ct));

    [HttpGet("{clientId}")]
    public async Task<IActionResult> Get(string clientId, CancellationToken ct) => Respond(await queries.GetAsync(clientId, ct));

    /// <summary>The generated client secret is returned once in this response and can never be read again.</summary>
    [HttpPost]
    public async Task<IActionResult> Register([FromBody] RegisterClientRequest request, CancellationToken ct) =>
        Respond(await commands.RegisterAsync(request, ct),
            result => CreatedAtAction(nameof(Get), new { clientId = result.ClientId }, result));

    [HttpPut("{clientId}")]
    public async Task<IActionResult> Update(string clientId, [FromBody] UpdateClientRequest request, CancellationToken ct) =>
        Respond(await commands.UpdateAsync(clientId, request, ct));

    [HttpPost("{clientId}/secret")]
    public async Task<IActionResult> RotateSecret(string clientId, CancellationToken ct) =>
        Respond(await commands.RotateSecretAsync(clientId, ct));

    [HttpPut("{clientId}/status")]
    public async Task<IActionResult> SetStatus(string clientId, [FromBody] SetStatusRequest request, CancellationToken ct) =>
        Respond(await commands.SetEnabledAsync(clientId, request.IsActive, ct));

    [HttpDelete("{clientId}")]
    public async Task<IActionResult> Delete(string clientId, CancellationToken ct) => Respond(await commands.DeleteAsync(clientId, ct));
}

[Route("api/v1/scopes")]
public sealed class ScopesController(IScopeQueryService queries, IScopeCommandService commands) : AdminApiController
{
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<ScopeDto>>> List(CancellationToken ct) => Ok(await queries.ListAsync(ct));

    [HttpGet("{name}")]
    public async Task<IActionResult> Get(string name, CancellationToken ct) => Respond(await queries.GetAsync(name, ct));

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] SaveScopeRequest request, CancellationToken ct) =>
        Respond(await commands.CreateAsync(request, ct), scope => CreatedAtAction(nameof(Get), new { name = scope.Name }, scope));

    [HttpPut("{name}")]
    public async Task<IActionResult> Update(string name, [FromBody] SaveScopeRequest request, CancellationToken ct) =>
        Respond(await commands.UpdateAsync(name, request, ct));

    [HttpDelete("{name}")]
    public async Task<IActionResult> Delete(string name, CancellationToken ct) => Respond(await commands.DeleteAsync(name, ct));
}

[Route("api/v1/roles")]
public sealed class RolesController(IRoleService roles) : AdminApiController
{
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<RoleDto>>> List(CancellationToken ct) => Ok(await roles.ListAsync(ct));

    [HttpGet("{name}")]
    public async Task<IActionResult> Get(string name, CancellationToken ct) =>
        (await roles.ListAsync(ct)).FirstOrDefault(r => string.Equals(r.Name, name, StringComparison.OrdinalIgnoreCase)) is { } role
            ? Ok(role)
            : ToProblem(ResultErrors.NotFound("Role"));

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateRoleRequest request, CancellationToken ct) =>
        Respond(await roles.CreateAsync(request, ct), role => CreatedAtAction(nameof(Get), new { name = role.Name }, role));

    [HttpDelete("{name}")]
    public async Task<IActionResult> Delete(string name, CancellationToken ct) => Respond(await roles.DeleteAsync(name, ct));

    /// <summary>The API scopes this role may receive in a user token.</summary>
    [HttpGet("{name}/permissions")]
    public async Task<IActionResult> GetPermissions(string name, [FromServices] IRolePermissionService permissions, CancellationToken ct) =>
        Respond(await permissions.GetAsync(name, ct));

    /// <summary>Replaces the whole set of scopes the role may receive. Send an empty list to switch all of them off.</summary>
    [HttpPut("{name}/permissions")]
    public async Task<IActionResult> SetPermissions(string name, [FromBody] SetRolePermissionsRequest request, [FromServices] IRolePermissionService permissions, CancellationToken ct) =>
        Respond(await permissions.SetAsync(name, request, ct));
}

[Route("api/v1/audit-logs")]
public sealed class AuditLogsController(IAuditReader reader) : AdminApiController
{
    [HttpGet]
    public async Task<ActionResult<PagedResult<AuditLogDto>>> Query(
        [FromQuery] string? action, [FromQuery] string? actor, [FromQuery] bool? success,
        [FromQuery] int page = 1, [FromQuery] int pageSize = 50, CancellationToken ct = default) =>
        Ok(await reader.QueryAsync(new AuditQuery(action, actor, success, page, pageSize), ct));
}
