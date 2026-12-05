using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin.Audit;

public sealed class IndexModel(IAuditReader reader) : PageModel
{
    [BindProperty(SupportsGet = true)] public string? Action { get; set; }
    [BindProperty(SupportsGet = true)] public string? Actor { get; set; }
    [BindProperty(SupportsGet = true)] public bool? Success { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNumber { get; set; } = 1;
    public PagedResult<AuditLogDto> Logs { get; private set; } = new([], 1, 50, 0);

    public async Task OnGetAsync(CancellationToken ct) =>
        Logs = await reader.QueryAsync(new AuditQuery(Action, Actor, Success, PageNumber, 50), ct);
}
