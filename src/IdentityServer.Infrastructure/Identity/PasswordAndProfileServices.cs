using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Infrastructure.Identity;

internal sealed class PasswordService(
    UserManager<AspNetUser> userManager,
    IUserLookup lookup,
    UserGovernance governance,
    ISessionRevoker sessionRevoker,
    IUserNotifier notifier,
    IAuditWriter audit,
    PasswordResetThrottle resetThrottle,
    ILogger<PasswordService> logger) : IPasswordService
{
    private const string GenericResetFailure = "The reset token is invalid or has expired.";

    public async Task<Result> ChangeAsync(long userId, ChangePasswordRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsActive)
        {
            return ResultErrors.NotFound("User");
        }

        // The current password is a credential check like sign-in: it must respect and feed the lockout, otherwise a
        // stolen access token could guess it without limit and take the account over permanently.
        if (await userManager.IsLockedOutAsync(user))
        {
            await audit.WriteAsync("password.change", false, userId.ToString(), "locked out", ct: ct);
            return ResultErrors.Forbidden("The account is temporarily locked. Try again later.");
        }
        if (!await userManager.CheckPasswordAsync(user, request.CurrentPassword))
        {
            await userManager.AccessFailedAsync(user);
            await audit.WriteAsync("password.change", false, userId.ToString(), "wrong current password", ct: ct);
            return ResultErrors.Validation("The current password is incorrect.");
        }
        await userManager.ResetAccessFailedCountAsync(user);

        var result = await userManager.ChangePasswordAsync(user, request.CurrentPassword, request.NewPassword);
        if (!result.Succeeded)
        {
            await audit.WriteAsync("password.change", false, userId.ToString(), ct: ct);
            return result.Errors.Any(e => e.Code == nameof(IdentityErrorDescriber.PasswordMismatch))
                ? ResultErrors.Validation("The current password is incorrect.")
                : UserMapper.ToError(result, "The password could not be changed.");
        }

        await sessionRevoker.RevokeUserSessionsAsync(userId, ct);
        await audit.WriteAsync("password.change", true, userId.ToString(), ct: ct);
        return Result.Ok();
    }

    public async Task<Result> AdminResetAsync(long userId, ResetPasswordRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null)
        {
            return ResultErrors.NotFound("User");
        }

        if (await governance.CheckCanManageAsync(user) is { } notAllowed)
        {
            await audit.WriteAsync("password.admin_reset", false, userId.ToString(), notAllowed.Message, ct: ct);
            return notAllowed;
        }

        var token = await userManager.GeneratePasswordResetTokenAsync(user);
        var result = await userManager.ResetPasswordAsync(user, token, request.NewPassword);
        if (!result.Succeeded)
        {
            await audit.WriteAsync("password.admin_reset", false, userId.ToString(), ct: ct);
            return UserMapper.ToError(result, "The password could not be reset.");
        }

        await userManager.SetLockoutEndDateAsync(user, null);
        await userManager.ResetAccessFailedCountAsync(user);
        await sessionRevoker.RevokeUserSessionsAsync(userId, ct);
        await audit.WriteAsync("password.admin_reset", true, userId.ToString(), ct: ct);
        return Result.Ok();
    }

    public async Task RequestResetAsync(ForgotPasswordRequest request, CancellationToken ct = default)
    {
        try
        {
            if (RequestValidator.Validate(request) is not null)
            {
                return;
            }
            // Per-account cooldown (the rate limiter is per IP, so rotating IPs could otherwise flood one person with
            // reset SMS/emails and run up the gateway bill). Applied before the lookup so known and unknown behave alike.
            if (!resetThrottle.TryAcquire(request.Identifier))
            {
                await audit.WriteAsync("password.forgot", false, IdentifierMasker.Mask(request.Identifier), "throttled", ct: ct);
                return;
            }

            var user = await lookup.FindByIdentifierAsync(request.Identifier, ct);
            if (user is null || !user.IsActive)
            {
                await audit.WriteAsync("password.forgot", false, null, "Unknown or inactive identifier", ct: ct);
                return;
            }

            var token = await userManager.GeneratePasswordResetTokenAsync(user);
            await notifier.SendPasswordResetAsync(await UserMapper.ToDtoAsync(userManager, user), token, ct);
            await audit.WriteAsync("password.forgot", true, user.Id.ToString(), ct: ct);
        }
        catch (Exception ex)
        {
            // Never surface failures to the caller: that would allow account enumeration.
            logger.LogError(ex, "Password reset request failed");
        }
    }

    public async Task<Result> CompleteResetAsync(CompletePasswordResetRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        var user = await lookup.FindByIdentifierAsync(request.Identifier, ct);
        if (user is null || !user.IsActive)
        {
            return ResultErrors.Validation(GenericResetFailure);
        }

        var result = await userManager.ResetPasswordAsync(user, request.Token, request.NewPassword);
        if (!result.Succeeded)
        {
            await audit.WriteAsync("password.reset", false, user.Id.ToString(), ct: ct);
            return result.Errors.Any(e => e.Code == nameof(IdentityErrorDescriber.InvalidToken))
                ? ResultErrors.Validation(GenericResetFailure)
                : UserMapper.ToError(result, "The password could not be reset.");
        }

        // Proving control of the account through the reset token is exactly what lifts a lockout.
        await userManager.SetLockoutEndDateAsync(user, null);
        await userManager.ResetAccessFailedCountAsync(user);
        await sessionRevoker.RevokeUserSessionsAsync(user.Id, ct);
        await audit.WriteAsync("password.reset", true, user.Id.ToString(), ct: ct);
        return Result.Ok();
    }
}

internal sealed class ProfileService(UserManager<AspNetUser> userManager, IAuditWriter audit) : IProfileService
{
    public async Task<Result<UserDto>> UpdateAsync(long userId, UpdateProfileRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null)
        {
            return ResultErrors.NotFound("User");
        }
        user.Name = request.Name.Trim();
        var result = await userManager.UpdateAsync(user);
        if (!result.Succeeded)
        {
            return UserMapper.ToError(result);
        }
        await audit.WriteAsync("profile.update", true, userId.ToString(), ct: ct);
        return await UserMapper.ToDtoAsync(userManager, user);
    }
}

internal sealed class RoleService(
    RoleManager<AspNetRole> roleManager,
    UserManager<AspNetUser> userManager,
    IAuditWriter audit) : IRoleService
{
    public async Task<IReadOnlyList<RoleDto>> ListAsync(CancellationToken ct = default)
    {
        // One COUNT per role in SQL: loading every member just to count them pulled the whole user table into memory.
        return await roleManager.Roles
            .OrderBy(r => r.Name)
            .Select(r => new RoleDto(r.Id, r.Name!, r.UserRoles!.Count()))
            .ToListAsync(ct);
    }

    public async Task<Result<RoleDto>> CreateAsync(CreateRoleRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        var name = request.Name.Trim().ToLowerInvariant();
        if (await roleManager.RoleExistsAsync(name))
        {
            return ResultErrors.Conflict($"Role '{name}' already exists.");
        }
        var role = new AspNetRole { Name = name };
        var created = await roleManager.CreateAsync(role);
        if (!created.Succeeded)
        {
            return UserMapper.ToError(created);
        }
        await audit.WriteAsync("role.create", true, name, ct: ct);
        return new RoleDto(role.Id, name, 0);
    }

    public async Task<Result> DeleteAsync(string name, CancellationToken ct = default)
    {
        var role = await roleManager.FindByNameAsync(name);
        if (role is null)
        {
            return ResultErrors.NotFound("Role");
        }
        if (AppRoles.All.Contains(role.Name, StringComparer.OrdinalIgnoreCase))
        {
            return ResultErrors.Conflict("Built-in roles cannot be deleted.");
        }
        if ((await userManager.GetUsersInRoleAsync(role.Name!)).Count > 0)
        {
            return ResultErrors.Conflict("The role is still assigned to users.");
        }
        var deleted = await roleManager.DeleteAsync(role);
        if (!deleted.Succeeded)
        {
            return UserMapper.ToError(deleted);
        }
        await audit.WriteAsync("role.delete", true, name, ct: ct);
        return Result.Ok();
    }
}
