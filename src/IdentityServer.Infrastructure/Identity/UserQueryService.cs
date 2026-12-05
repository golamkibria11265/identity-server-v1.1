using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Infrastructure.Identity;

internal sealed class UserQueryService(UserManager<AspNetUser> userManager, IActorContext actor) : IUserQueryService
{
    /// <summary>
    /// A plain administrator manages ordinary users only, so other admins and the super administrator are invisible to them
    /// (answered as "not found" so their existence is not even confirmed). Super administrator, trusted services and the system see everyone.
    /// </summary>
    private bool HidesPrivilegedAccounts => actor.IsAdmin && !actor.HasFullAccess;

    public async Task<Result<UserDto>> GetByIdAsync(long id, CancellationToken ct = default)
    {
        var user = await userManager.FindByIdAsync(id.ToString());
        return await VisibleAsync(user);
    }

    public async Task<Result<UserDto>> GetByMobileAsync(string mobile, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(mobile))
        {
            return ResultErrors.Validation("Mobile number is required.");
        }
        var user = await userManager.FindByNameAsync(mobile.Trim());
        return await VisibleAsync(user);
    }

    public async Task<PagedResult<UserDto>> ListAsync(PageRequest request, CancellationToken ct = default)
    {
        IQueryable<AspNetUser> query = userManager.Users.AsNoTracking();

        if (HidesPrivilegedAccounts)
        {
            query = query.Where(u => !u.UserRoles!.Any(ur =>
                ur.Role!.Name == AppRoles.SuperAdmin || ur.Role!.Name == AppRoles.Admin));
        }
        if (request.SafeSearch is { } search)
        {
            query = query.Where(u => u.Name.Contains(search)
                                     || (u.Email != null && u.Email.Contains(search))
                                     || (u.UserName != null && u.UserName.Contains(search)));
        }

        var total = await query.CountAsync(ct);
        var users = await query.OrderBy(u => u.Id).Skip(request.Skip).Take(request.SafePageSize).ToListAsync(ct);

        var items = new List<UserDto>(users.Count);
        foreach (var user in users)
        {
            items.Add(await UserMapper.ToDtoAsync(userManager, user));
        }
        return new PagedResult<UserDto>(items, request.SafePage, request.SafePageSize, total);
    }

    private async Task<Result<UserDto>> VisibleAsync(AspNetUser? user)
    {
        if (user is null)
        {
            return ResultErrors.NotFound("User");
        }
        var dto = await UserMapper.ToDtoAsync(userManager, user);
        if (actor.UserId == dto.Id)
        {
            return dto; // everyone may see their own account (an admin's /me used to answer 404)
        }
        var privileged = dto.Roles.Any(r => AppRoles.Privileged.Contains(r, StringComparer.OrdinalIgnoreCase));
        return HidesPrivilegedAccounts && privileged ? ResultErrors.NotFound("User") : dto;
    }
}
