using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin.Scopes;

public sealed class IndexModel(IScopeQueryService queries, IScopeCommandService commands) : PageModel
{
    public IReadOnlyList<ScopeDto> Scopes { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct) => Scopes = await queries.ListAsync(ct);

    public async Task<IActionResult> OnPostDeleteAsync(string name, CancellationToken ct)
    {
        var result = await commands.DeleteAsync(name, ct);
        if (result.Succeeded) TempData["Message"] = "Scope deleted.";
        else TempData["Error"] = result.Error!.Message;
        return RedirectToPage();
    }
}
