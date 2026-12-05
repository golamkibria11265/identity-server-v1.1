using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin.Clients;

public sealed class IndexModel(IClientQueryService queries, IClientCommandService commands) : PageModel
{
    [BindProperty(SupportsGet = true)] public string? Search { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNumber { get; set; } = 1;
    public PagedResult<ClientDto> Clients { get; private set; } = new([], 1, 25, 0);

    public async Task OnGetAsync(CancellationToken ct) =>
        Clients = await queries.ListAsync(new PageRequest(PageNumber, 25, Search), ct);

    public async Task<IActionResult> OnPostToggleAsync(string clientId, bool enable, CancellationToken ct) =>
        Done(await commands.SetEnabledAsync(clientId, enable, ct), enable ? "Application enabled." : "Application disabled; its tokens were revoked.");

    public async Task<IActionResult> OnPostDeleteAsync(string clientId, CancellationToken ct) =>
        Done(await commands.DeleteAsync(clientId, ct), "Application deleted.");

    private IActionResult Done(Result result, string success)
    {
        if (result.Succeeded) TempData["Message"] = success;
        else TempData["Error"] = result.Error!.Message;
        return RedirectToPage(new { Search, p = PageNumber });
    }
}
