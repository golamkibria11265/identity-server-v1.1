using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin.Users;

public sealed class EditModel(
    IUserQueryService queries,
    IUserCommandService commands,
    IUserRoleService userRoles,
    IRoleAssignmentPolicy rolePolicy,
    IPasswordService passwords) : PageModel
{
    public sealed class UserForm
    {
        public string Name { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public string MobileNumber { get; set; } = string.Empty;
        public string? Password { get; set; }
        public bool IsActive { get; set; } = true;
        public string? Status { get; set; }
        public long? TrxLimitPackageId { get; set; }
        public long? TrxFeePackageId { get; set; }
        public List<string> SelectedRoles { get; set; } = [];
    }

    [BindProperty] public UserForm Input { get; set; } = new();
    [BindProperty] public string? NewPassword { get; set; }

    public long? Id { get; private set; }
    public bool IsNew => Id is null;
    public IReadOnlyList<RoleDto> AllRoles { get; private set; } = [];
    public IReadOnlyList<string> Problems { get; private set; } = [];
    public UserDto? Existing { get; private set; }

    /// <summary>The single super administrator: roles and active state are fixed so nobody can lock themselves out.</summary>
    public bool IsSuperAdminAccount => Existing?.Roles.Contains(AppRoles.SuperAdmin) == true;

    public async Task<IActionResult> OnGetAsync(long? id, CancellationToken ct)
    {
        Id = id;
        AllRoles = await rolePolicy.AssignableRolesAsync(ct);
        if (id is null)
        {
            return Page();
        }

        var result = await queries.GetByIdAsync(id.Value, ct);
        if (!result.Succeeded)
        {
            return NotFound();
        }
        Existing = result.Value;
        Input = new UserForm
        {
            Name = Existing!.Name,
            Email = Existing.Email ?? string.Empty,
            MobileNumber = Existing.UserName ?? string.Empty,
            IsActive = Existing.IsActive,
            Status = Existing.Status,
            TrxLimitPackageId = Existing.TrxLimitPackageId,
            TrxFeePackageId = Existing.TrxFeePackageId,
            SelectedRoles = Existing.Roles.ToList()
        };
        return Page();
    }

    public async Task<IActionResult> OnPostSaveAsync(long? id, CancellationToken ct)
    {
        Id = id;
        Result<UserDto> saved;
        if (id is null)
        {
            saved = await commands.CreateAsync(new CreateUserRequest
            {
                Name = Input.Name,
                Email = Input.Email,
                MobileNumber = Input.MobileNumber,
                Password = Input.Password ?? string.Empty,
                Roles = Input.SelectedRoles,
                IsActive = Input.IsActive,
                TrxLimitPackageId = Input.TrxLimitPackageId,
                TrxFeePackageId = Input.TrxFeePackageId
            }, ct);
        }
        else
        {
            saved = await commands.UpdateAsync(id.Value, new UpdateUserRequest
            {
                Name = Input.Name,
                Email = Input.Email,
                MobileNumber = Input.MobileNumber,
                Status = Input.Status,
                TrxLimitPackageId = Input.TrxLimitPackageId,
                TrxFeePackageId = Input.TrxFeePackageId
            }, ct);

            var isSuperAdmin = saved.Succeeded && saved.Value!.Roles.Contains(AppRoles.SuperAdmin);
            if (saved.Succeeded && !isSuperAdmin)
            {
                saved = await userRoles.SetRolesAsync(id.Value, Input.SelectedRoles, ct);
            }
            if (saved.Succeeded && !isSuperAdmin && saved.Value!.IsActive != Input.IsActive)
            {
                var toggled = await commands.SetActiveAsync(id.Value, Input.IsActive, ct);
                if (!toggled.Succeeded)
                {
                    saved = toggled.Error!;
                }
            }
        }

        if (!saved.Succeeded)
        {
            return await ShowProblemsAsync(saved.Error!, ct);
        }
        TempData["Message"] = id is null ? "User created." : "User saved.";
        return RedirectToPage("Index");
    }

    public async Task<IActionResult> OnPostResetPasswordAsync(long id, CancellationToken ct)
    {
        Id = id;
        var result = await passwords.AdminResetAsync(id, new ResetPasswordRequest { NewPassword = NewPassword ?? string.Empty }, ct);
        if (!result.Succeeded)
        {
            return await ShowProblemsAsync(result.Error!, ct, reloadExisting: true);
        }
        TempData["Message"] = "Password reset. All existing sessions of this user were revoked.";
        return RedirectToPage(new { id });
    }

    private async Task<IActionResult> ShowProblemsAsync(Error error, CancellationToken ct, bool reloadExisting = false)
    {
        Problems = error.Details is { Count: > 0 } ? error.Details : [error.Message];
        AllRoles = await rolePolicy.AssignableRolesAsync(ct);
        if (Id is { } id)
        {
            Existing = (await queries.GetByIdAsync(id, ct)).Value;
            if (reloadExisting && Existing is not null)
            {
                Input.Name = Existing.Name;
            }
        }
        return Page();
    }
}
