using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;

namespace IdentityServer.Infrastructure.Identity;

internal sealed class UserCommandService(
    UserManager<AspNetUser> userManager,
    RoleManager<AspNetRole> roleManager,
    IUserLookup lookup,
    UserGovernance governance,
    ISessionRevoker sessionRevoker,
    IAuditWriter audit,
    ISecurityNotices notices,
    IActorContext actor,
    TimeProvider clock) : IUserCommandService
{
    public async Task<Result<UserDto>> CreateAsync(CreateUserRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }

        var email = request.Email.Trim();
        var mobile = request.MobileNumber.Trim();

        if (await lookup.FindByIdentifierAsync(email, ct) is not null)
        {
            return ResultErrors.Conflict("A user with this email already exists.");
        }
        if (await userManager.FindByNameAsync(mobile) is not null)
        {
            return ResultErrors.Conflict("A user with this mobile number already exists.");
        }

        var roles = request.Roles.Select(r => r.Trim().ToLowerInvariant()).Distinct().ToList();
        foreach (var role in roles)
        {
            if (!await roleManager.RoleExistsAsync(role))
            {
                return ResultErrors.Validation($"Role '{role}' does not exist.");
            }
        }
        if (governance.CheckAssignable(roles, []) is { } notAllowed)
        {
            await audit.WriteAsync("user.create", false, IdentifierMasker.Mask(mobile), notAllowed.Message, ct: ct);
            return notAllowed;
        }

        var user = new AspNetUser
        {
            UserName = mobile,
            PhoneNumber = mobile,
            Email = email,
            Name = request.Name.Trim(),
            IsActive = request.IsActive,
            TrxLimitPackageId = request.TrxLimitPackageId ?? 0,
            TrxFeePackageId = request.TrxFeePackageId ?? 0,
            CreatedAtUtc = clock.GetUtcNow().UtcDateTime,
            LockoutEnabled = true
        };

        var created = await userManager.CreateAsync(user, request.Password);
        if (!created.Succeeded)
        {
            await audit.WriteAsync("user.create", false, IdentifierMasker.Mask(mobile), "Rejected by identity validation", ct: ct);
            return UserMapper.ToError(created, "The user could not be created.");
        }

        if (roles.Count > 0)
        {
            var assigned = await userManager.AddToRolesAsync(user, roles);
            if (!assigned.Succeeded)
            {
                await userManager.DeleteAsync(user); // compensate: never leave a half-created account
                await audit.WriteAsync("user.create", false, IdentifierMasker.Mask(mobile), "Role assignment failed; rolled back", ct: ct);
                return UserMapper.ToError(assigned, "Roles could not be assigned.");
            }
        }

        await audit.WriteAsync("user.create", true, user.Id.ToString(), $"roles=[{string.Join(',', roles)}]", ct: ct);
        return await UserMapper.ToDtoAsync(userManager, user);
    }

    public async Task<Result<UserDto>> UpdateAsync(long id, UpdateUserRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        var user = await userManager.FindByIdAsync(id.ToString());
        if (user is null)
        {
            return ResultErrors.NotFound("User");
        }
        if (await governance.CheckCanManageAsync(user) is { } notAllowed)
        {
            await audit.WriteAsync("user.update", false, id.ToString(), notAllowed.Message, ct: ct);
            return notAllowed;
        }

        if (!string.IsNullOrWhiteSpace(request.Email) &&
            !string.Equals(request.Email.Trim(), user.Email, StringComparison.OrdinalIgnoreCase))
        {
            var owner = await lookup.FindByIdentifierAsync(request.Email, ct);
            if (owner is not null && owner.Id != user.Id)
            {
                return ResultErrors.Conflict("A user with this email already exists.");
            }
            var emailResult = await userManager.SetEmailAsync(user, request.Email.Trim());
            if (!emailResult.Succeeded)
            {
                return UserMapper.ToError(emailResult);
            }
        }

        if (!string.IsNullOrWhiteSpace(request.MobileNumber) && request.MobileNumber.Trim() != user.UserName)
        {
            var mobile = request.MobileNumber.Trim();
            var owner = await userManager.FindByNameAsync(mobile);
            if (owner is not null && owner.Id != user.Id)
            {
                return ResultErrors.Conflict("A user with this mobile number already exists.");
            }
            var nameResult = await userManager.SetUserNameAsync(user, mobile);
            if (!nameResult.Succeeded)
            {
                return UserMapper.ToError(nameResult);
            }
            await userManager.SetPhoneNumberAsync(user, mobile);
        }

        if (!string.IsNullOrWhiteSpace(request.Name)) user.Name = request.Name.Trim();
        if (request.Status is not null) user.Status = request.Status.Trim();
        if (request.TrxLimitPackageId is not null) user.TrxLimitPackageId = request.TrxLimitPackageId;
        if (request.TrxFeePackageId is not null) user.TrxFeePackageId = request.TrxFeePackageId;

        var updated = await userManager.UpdateAsync(user);
        if (!updated.Succeeded)
        {
            return UserMapper.ToError(updated);
        }
        await audit.WriteAsync("user.update", true, user.Id.ToString(), ct: ct);
        return await UserMapper.ToDtoAsync(userManager, user);
    }

    public async Task<Result> SetActiveAsync(long id, bool isActive, CancellationToken ct = default)
    {
        var user = await userManager.FindByIdAsync(id.ToString());
        if (user is null)
        {
            return ResultErrors.NotFound("User");
        }
        if (await governance.CheckCanManageAsync(user) is { } notAllowed)
        {
            await audit.WriteAsync(isActive ? "user.activate" : "user.deactivate", false, id.ToString(), notAllowed.Message, ct: ct);
            return notAllowed;
        }
        if (!isActive && await governance.CheckNotSuperAdminAsync(user, "deactivated") is { } protectedAccount)
        {
            return protectedAccount;
        }

        user.IsActive = isActive;
        var result = await userManager.UpdateAsync(user);
        if (!result.Succeeded)
        {
            return UserMapper.ToError(result);
        }
        if (!isActive)
        {
            await userManager.UpdateSecurityStampAsync(user);
            await sessionRevoker.RevokeUserSessionsAsync(user.Id, ct);
        }
        await audit.WriteAsync(isActive ? "user.activate" : "user.deactivate", true, user.Id.ToString(), ct: ct);
        return Result.Ok();
    }

    public async Task<Result> UnlockAsync(long id, CancellationToken ct = default)
    {
        var user = await userManager.FindByIdAsync(id.ToString());
        if (user is null)
        {
            return ResultErrors.NotFound("User");
        }
        if (await governance.CheckCanManageAsync(user) is { } notAllowed)
        {
            await audit.WriteAsync("user.unlock", false, id.ToString(), notAllowed.Message, ct: ct);
            return notAllowed;
        }
        await userManager.SetLockoutEndDateAsync(user, null);
        await userManager.ResetAccessFailedCountAsync(user);
        await audit.WriteAsync("user.unlock", true, user.Id.ToString(), ct: ct);
        return Result.Ok();
    }

    public async Task<Result> ResetMfaAsync(long id, CancellationToken ct = default)
    {
        var user = await userManager.FindByIdAsync(id.ToString());
        if (user is null)
        {
            return ResultErrors.NotFound("User");
        }
        if (await governance.CheckCanManageAsync(user) is { } notAllowed)
        {
            await audit.WriteAsync("user.mfa.reset", false, id.ToString(), notAllowed.Message, ct: ct);
            return notAllowed;
        }

        await userManager.SetTwoFactorEnabledAsync(user, false);
        user.LastTotpStep = null;                                        // a new key starts with a clean replay guard
        await userManager.ResetAuthenticatorKeyAsync(user);              // the old app's codes stop working (also rotates the stamp)
        await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 0); // and so do the old recovery codes
        await sessionRevoker.RevokeUserSessionsAsync(user.Id, ct);
        await audit.WriteAsync("user.mfa.reset", true, user.Id.ToString(), ct: ct);
        await notices.SendAsync(user.Id, SecurityNotice.TwoFactorResetByAdministrator, ct); // the owner must hear about it
        return Result.Ok();
    }

    public async Task<Result> DeleteAsync(long id, CancellationToken ct = default)
    {
        var user = await userManager.FindByIdAsync(id.ToString());
        if (user is null)
        {
            return ResultErrors.NotFound("User");
        }
        if (actor.UserId == user.Id)
        {
            return ResultErrors.Conflict("You cannot delete your own account.");
        }
        if (await governance.CheckCanManageAsync(user) is { } notAllowed)
        {
            await audit.WriteAsync("user.delete", false, id.ToString(), notAllowed.Message, ct: ct);
            return notAllowed;
        }
        if (await governance.CheckNotSuperAdminAsync(user, "deleted") is { } protectedAccount)
        {
            return protectedAccount;
        }

        await sessionRevoker.RevokeUserSessionsAsync(user.Id, ct);
        var result = await userManager.DeleteAsync(user);
        if (!result.Succeeded)
        {
            return UserMapper.ToError(result);
        }
        await audit.WriteAsync("user.delete", true, id.ToString(), ct: ct);
        return Result.Ok();
    }
}

internal sealed class UserRoleService(
    UserManager<AspNetUser> userManager,
    RoleManager<AspNetRole> roleManager,
    UserGovernance governance,
    ISessionRevoker sessionRevoker,
    IAuditWriter audit) : IUserRoleService
{
    public async Task<Result<UserDto>> SetRolesAsync(long id, IReadOnlyCollection<string> roles, CancellationToken ct = default)
    {
        var user = await userManager.FindByIdAsync(id.ToString());
        if (user is null)
        {
            return ResultErrors.NotFound("User");
        }
        if (await governance.CheckCanManageAsync(user) is { } notAllowed)
        {
            await audit.WriteAsync("user.roles.set", false, id.ToString(), notAllowed.Message, ct: ct);
            return notAllowed;
        }

        var desired = roles.Select(r => r.Trim().ToLowerInvariant()).Where(r => r.Length > 0).Distinct().ToList();
        foreach (var role in desired)
        {
            if (!await roleManager.RoleExistsAsync(role))
            {
                return ResultErrors.Validation($"Role '{role}' does not exist.");
            }
        }

        var current = (await userManager.GetRolesAsync(user)).ToList();
        if (governance.CheckAssignable(desired, current) is { } cannotAssign)
        {
            await audit.WriteAsync("user.roles.set", false, id.ToString(), cannotAssign.Message, ct: ct);
            return cannotAssign;
        }

        var toRemove = current.Except(desired, StringComparer.OrdinalIgnoreCase).ToList();
        var toAdd = desired.Except(current, StringComparer.OrdinalIgnoreCase).ToList();

        if (toRemove.Contains(AppRoles.SuperAdmin, StringComparer.OrdinalIgnoreCase))
        {
            return ResultErrors.Conflict("The super administrator role cannot be removed.");
        }

        if (toRemove.Count > 0)
        {
            var removed = await userManager.RemoveFromRolesAsync(user, toRemove);
            if (!removed.Succeeded) return UserMapper.ToError(removed);
        }
        if (toAdd.Count > 0)
        {
            var added = await userManager.AddToRolesAsync(user, toAdd);
            if (!added.Succeeded) return UserMapper.ToError(added);
        }

        // Only a real change may invalidate sessions: re-saving the same roles must not sign the user out of every app.
        if (toRemove.Count > 0 || toAdd.Count > 0)
        {
            await userManager.UpdateSecurityStampAsync(user);
        }
        if (toRemove.Count > 0)
        {
            // Access tokens carry roles: a demoted admin's tokens must stop working now, not when they expire.
            await sessionRevoker.RevokeUserSessionsAsync(user.Id, ct);
        }
        await audit.WriteAsync("user.roles.set", true, id.ToString(), $"roles=[{string.Join(',', desired)}]", ct: ct);
        return await UserMapper.ToDtoAsync(userManager, user);
    }
}
