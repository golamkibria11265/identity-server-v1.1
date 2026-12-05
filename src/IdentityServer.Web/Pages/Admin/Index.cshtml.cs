using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin;

public sealed class IndexModel(
    IUserQueryService users,
    IClientQueryService clients,
    IScopeQueryService scopes,
    IRoleService roles,
    IAuditReader audit) : PageModel
{
    public int UserCount { get; private set; }
    public int ClientCount { get; private set; }
    public int ScopeCount { get; private set; }
    public int RoleCount { get; private set; }
    public IReadOnlyList<AuditLogDto> Recent { get; private set; } = [];
    public int FailedLoginsLast50 { get; private set; }

    /// <summary>Platform figures (applications, scopes, roles, audit) are for the super administrator only.</summary>
    public bool IsSuperAdmin { get; private set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        IsSuperAdmin = User.IsInRole(AppRoles.SuperAdmin);
        UserCount = (await users.ListAsync(new PageRequest(1, 1), ct)).Total;
        if (!IsSuperAdmin)
        {
            return;
        }

        ClientCount = (await clients.ListAsync(new PageRequest(1, 1), ct)).Total;
        ScopeCount = (await scopes.ListAsync(ct)).Count;
        RoleCount = (await roles.ListAsync(ct)).Count;

        var page = await audit.QueryAsync(new AuditQuery(PageSize: 50), ct);
        Recent = page.Items.Take(10).ToList();
        FailedLoginsLast50 = page.Items.Count(i => !i.Success && i.Action.StartsWith("auth.", StringComparison.Ordinal));
    }
}
