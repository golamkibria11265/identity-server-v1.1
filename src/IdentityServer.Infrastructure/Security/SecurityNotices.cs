using IdentityServer.Application.Abstractions;
using IdentityServer.Infrastructure.Identity;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;

namespace IdentityServer.Infrastructure.Security;

internal sealed class SecurityNotices(UserManager<AspNetUser> users, IUserNotifier notifier, ILogger<SecurityNotices> logger) : ISecurityNotices
{
    public async Task SendAsync(long userId, SecurityNotice notice, CancellationToken ct = default)
    {
        try
        {
            var user = await users.FindByIdAsync(userId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (user is null)
            {
                return;
            }
            await notifier.SendSecurityNoticeAsync(await UserMapper.ToDtoAsync(users, user), notice, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The security change already happened and is audited; an SMS/email outage must not undo or fail it.
            logger.LogError(ex, "Could not deliver security notice {Notice} to user {UserId}.", notice, userId);
        }
    }
}
