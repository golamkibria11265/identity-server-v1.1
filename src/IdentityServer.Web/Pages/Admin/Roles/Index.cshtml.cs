using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin.Roles;

public sealed class IndexModel(IRoleService roles) : PageModel
{
    [BindProperty] public string NewRole { get; set; } = string.Empty;
    public IReadOnlyList<RoleDto> Roles { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct) => Roles = await roles.ListAsync(ct);

    public async Task<IActionResult> OnPostCreateAsync(CancellationToken ct)
    {
        var result = await roles.CreateAsync(new CreateRoleRequest { Name = NewRole }, ct);
        return Done(result, "Role created.");
    }

    public async Task<IActionResult> OnPostDeleteAsync(string name, CancellationToken ct) =>
        Done(await roles.DeleteAsync(name, ct), "Role deleted.");

    private IActionResult Done(Result result, string success)
    {
        if (result.Succeeded) TempData["Message"] = success;
        else TempData["Error"] = result.Error!.Details is { Count: > 0 } d ? string.Join(" ", d) : result.Error.Message;
        return RedirectToPage();
    }
}
