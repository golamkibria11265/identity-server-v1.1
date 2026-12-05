using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin.Users;

public sealed class IndexModel(IUserQueryService queries, IUserCommandService commands) : PageModel
{
    [BindProperty(SupportsGet = true)] public string? Search { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNumber { get; set; } = 1;
    public PagedResult<UserDto> Users { get; private set; } = new([], 1, 25, 0);

    public async Task OnGetAsync(CancellationToken ct) =>
        Users = await queries.ListAsync(new PageRequest(PageNumber, 25, Search), ct);

    public async Task<IActionResult> OnPostToggleAsync(long id, bool activate, CancellationToken ct) =>
        Done(await commands.SetActiveAsync(id, activate, ct), activate ? "User activated." : "User deactivated and sessions revoked.");

    public async Task<IActionResult> OnPostUnlockAsync(long id, CancellationToken ct) =>
        Done(await commands.UnlockAsync(id, ct), "User unlocked.");

    public async Task<IActionResult> OnPostResetMfaAsync(long id, CancellationToken ct) =>
        Done(await commands.ResetMfaAsync(id, ct), "Two-factor sign-in reset. The user sets up a new authenticator at next sign-in.");

    public async Task<IActionResult> OnPostDeleteAsync(long id, CancellationToken ct) =>
        Done(await commands.DeleteAsync(id, ct), "User deleted.");

    private IActionResult Done(Result result, string success)
    {
        if (result.Succeeded) TempData["Message"] = success;
        else TempData["Error"] = result.Error!.Message;
        return RedirectToPage(new { Search, p = PageNumber });
    }
}
