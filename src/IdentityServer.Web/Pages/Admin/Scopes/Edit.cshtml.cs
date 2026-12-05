using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin.Scopes;

public sealed class EditModel(IScopeQueryService queries, IScopeCommandService commands) : PageModel
{
    public sealed class ScopeForm
    {
        public string Name { get; set; } = string.Empty;
        public string? DisplayName { get; set; }
        public string? Description { get; set; }
        public string Resources { get; set; } = string.Empty;
    }

    [BindProperty] public ScopeForm Input { get; set; } = new();
    public string? NameRoute { get; private set; }
    public bool IsNew => NameRoute is null;
    public IReadOnlyList<string> Problems { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(string? name, CancellationToken ct)
    {
        NameRoute = name;
        if (name is null)
        {
            return Page();
        }
        var result = await queries.GetAsync(name, ct);
        if (!result.Succeeded || result.Value!.IsProtected)
        {
            return NotFound();
        }
        var s = result.Value;
        Input = new ScopeForm { Name = s.Name, DisplayName = s.DisplayName, Description = s.Description, Resources = string.Join(Environment.NewLine, s.Resources) };
        return Page();
    }

    public async Task<IActionResult> OnPostSaveAsync(string? name, CancellationToken ct)
    {
        NameRoute = name;
        var request = new SaveScopeRequest
        {
            Name = name ?? Input.Name,
            DisplayName = Input.DisplayName,
            Description = Input.Description,
            Resources = Input.Resources.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList()
        };

        var result = name is null ? await commands.CreateAsync(request, ct) : await commands.UpdateAsync(name, request, ct);
        if (!result.Succeeded)
        {
            Problems = result.Error!.Details is { Count: > 0 } d ? d : [result.Error.Message];
            return Page();
        }
        TempData["Message"] = "Scope saved.";
        return RedirectToPage("Index");
    }
}
