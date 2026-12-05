using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin.Roles;

public sealed class PermissionsModel(IRolePermissionService permissions, IScopeQueryService scopes) : PageModel
{
    public string RoleName { get; private set; } = string.Empty;
    public IReadOnlyList<ScopeDto> AvailableScopes { get; private set; } = [];
    public HashSet<string> Granted { get; private set; } = [];
    public IReadOnlyList<string> Problems { get; private set; } = [];

    /// <summary>Roles that are not limited by role permissions (the single super administrator).</summary>
    public bool IsUnrestricted => string.Equals(RoleName, AppRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase);

    public async Task<IActionResult> OnGetAsync(string name, CancellationToken ct)
    {
        var current = await permissions.GetAsync(name, ct);
        if (!current.Succeeded)
        {
            return NotFound();
        }
        await LoadAsync(current.Value!.Role, current.Value.Scopes, ct);
        return Page();
    }

    public async Task<IActionResult> OnPostSaveAsync(string name, [FromForm] List<string>? scopesSelected, CancellationToken ct)
    {
        var result = await permissions.SetAsync(name, new SetRolePermissionsRequest { Scopes = scopesSelected ?? [] }, ct);
        if (!result.Succeeded)
        {
            Problems = result.Error!.Details is { Count: > 0 } d ? d : [result.Error.Message];
            await LoadAsync(name, scopesSelected ?? [], ct);
            return Page();
        }
        TempData["Message"] = "Role permissions saved.";
        return RedirectToPage("Index");
    }

    private async Task LoadAsync(string role, IEnumerable<string> granted, CancellationToken ct)
    {
        RoleName = role;
        Granted = granted.ToHashSet(StringComparer.Ordinal);
        // Only role-controlled API scopes are listed: standard OpenID scopes, mcp:connect and identity.manage follow their own rules.
        AvailableScopes = (await scopes.ListAsync(ct)).Where(s => AppScopes.IsRoleControlled(s.Name)).ToList();
    }
}
