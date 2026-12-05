using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;

namespace IdentityServer.Infrastructure.Notifications;

/// <summary>
/// Default no-op notifier. Replace with an SMS/email implementation (e.g. SSL Wireless SMS gateway)
/// by registering your own IUserNotifier. The reset token is deliberately NOT logged.
/// </summary>
internal sealed class MissingNotifierStartupWarning(ILogger<MissingNotifierStartupWarning> logger) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        logger.LogError(
            "No IUserNotifier is registered: the default implementation delivers nothing, so password-reset (forgot password) " +
            "requests cannot reach users. Register an SMS/email notifier before relying on self-service password reset.");
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

internal sealed class LoggingUserNotifier(ILogger<LoggingUserNotifier> logger) : IUserNotifier
{
    public Task SendPasswordResetAsync(UserDto user, string token, CancellationToken ct = default)
    {
        logger.LogWarning(
            "Password reset requested for user {UserId} but no IUserNotifier is configured; the token was not delivered.",
            user.Id);
        return Task.CompletedTask;
    }
}
