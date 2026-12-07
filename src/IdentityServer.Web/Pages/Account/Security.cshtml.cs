using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Configuration;
using IdentityServer.Infrastructure.Persistence.Entities;
using IdentityServer.Web.OAuth;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace IdentityServer.Web.Pages.Account;

/// <summary>
/// Account security, hosted by the identity server so every application can simply link to it. A signed-in user chooses whether
/// to protect their account with two-step sign-in: scan a QR code with an authenticator app (RFC 6238 TOTP), prove it works with
/// one code, and save the recovery codes. Turning it off, or getting new recovery codes, asks for proof again, so a stolen browser
/// session cannot silently weaken the account. Administrators cannot turn it off (Security:RequireAdminMfa).
/// </summary>
[Authorize(AuthenticationSchemes = "Identity.Application")] // = IdentityConstants.ApplicationScheme (a constant is required here)
[EnableRateLimiting(AppPolicies.AuthRateLimit)]
public sealed class SecurityModel(
    UserManager<AspNetUser> userManager,
    SignInManager<AspNetUser> signInManager,
    ISessionRevoker sessionRevoker,
    IAuthenticatorVerifier authenticator,
    ISecurityNotices notices,
    IAuditWriter audit,
    IOptions<SecurityOptions> security) : PageModel
{
    private const int RecoveryCodeCount = 10;

    [BindProperty] public string Code { get; set; } = string.Empty;
    [BindProperty] public string Password { get; set; } = string.Empty;

    public bool Enabled { get; private set; }
    public bool RequiredByPolicy { get; private set; }
    public int RecoveryCodesLeft { get; private set; }
    public AuthenticatorSetup? Setup { get; private set; }

    /// <summary>Shown exactly once, in the response that created them. Never stored in a cookie, TempData or log.</summary>
    public IReadOnlyList<string>? RecoveryCodes { get; private set; }
    public string? Message { get; private set; }
    public string? Error { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await CurrentUserAsync();
        if (user is null)
        {
            return await SignedOutAsync();
        }
        await LoadAsync(user);
        return Page();
    }

    /// <summary>Confirms the first code from the app, then turns two-step sign-in on and hands out recovery codes.</summary>
    public async Task<IActionResult> OnPostEnableAsync()
    {
        var user = await CurrentUserAsync();
        if (user is null)
        {
            return await SignedOutAsync();
        }
        if (await userManager.GetTwoFactorEnabledAsync(user))
        {
            return RedirectToPage(); // already on: never replace a working key from here
        }
        if (await userManager.IsLockedOutAsync(user))
        {
            await audit.WriteAsync("auth.login.locked", false, user.Id.ToString(), "while turning on two-step sign-in");
            Error = "This account is temporarily locked. Try again later.";
            await LoadAsync(user);
            return Page();
        }
        // Re-authentication: a stolen browser session alone must not be able to attach someone else's authenticator to the account.
        if (string.IsNullOrEmpty(Password) || !await userManager.CheckPasswordAsync(user, Password))
        {
            await RejectAsync(user, "auth.mfa.enable.failure", "bad password while turning on two-step sign-in", "The password is not correct.");
            await LoadAsync(user);
            return Page();
        }
        if (!await VerifyAuthenticatorCodeAsync(user, Code))
        {
            await RejectAsync(user, "auth.mfa.failure", "bad code during self-service enrolment", "That code is not valid. Check the time on your phone and enter the current code.");
            await LoadAsync(user);
            return Page();
        }

        await userManager.SetTwoFactorEnabledAsync(user, true); // also rotates the security stamp: refresh tokens issued before are refused
        await userManager.ResetAccessFailedCountAsync(user);
        RecoveryCodes = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, RecoveryCodeCount) ?? []).ToList();
        await audit.WriteAsync("auth.mfa.enrolled", true, user.Id.ToString(), "self-service", actorOverride: user.Id.ToString());
        await notices.SendAsync(user.Id, SecurityNotice.TwoFactorEnabled, HttpContext.RequestAborted);
        await KeepSessionAsync(user);
        await LoadAsync(user);
        return Page();
    }

    /// <summary>Turns it off. Needs the password AND a current code (or a recovery code); refused for administrators.</summary>
    public async Task<IActionResult> OnPostDisableAsync()
    {
        var user = await CurrentUserAsync();
        if (user is null)
        {
            return await SignedOutAsync();
        }
        if (!await userManager.GetTwoFactorEnabledAsync(user))
        {
            return RedirectToPage();
        }
        if (await IsRequiredByPolicyAsync(user))
        {
            Error = "Two-step sign-in is required for your role and cannot be turned off.";
            await LoadAsync(user);
            return Page();
        }
        if (await userManager.IsLockedOutAsync(user))
        {
            await audit.WriteAsync("auth.login.locked", false, user.Id.ToString(), "while turning off two-step sign-in");
            Error = "This account is temporarily locked. Try again later.";
            await LoadAsync(user);
            return Page();
        }
        if (string.IsNullOrEmpty(Password) || !await userManager.CheckPasswordAsync(user, Password)
            || !await VerifyAuthenticatorOrRecoveryCodeAsync(user, Code))
        {
            await RejectAsync(user, "auth.mfa.disable.failure", "bad password or code", "The password or the code is not correct.");
            await LoadAsync(user);
            return Page();
        }

        await userManager.SetTwoFactorEnabledAsync(user, false);
        user.LastTotpStep = null;                                           // a new key starts with a clean replay guard
        await userManager.ResetAuthenticatorKeyAsync(user);                 // the old app's codes stop working
        await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 0);  // and so do the old recovery codes
        await userManager.ResetAccessFailedCountAsync(user);
        await sessionRevoker.RevokeUserSessionsAsync(user.Id, HttpContext.RequestAborted); // a weaker account: applications sign in again
        await audit.WriteAsync("user.mfa.disabled", true, user.Id.ToString(), "self-service", actorOverride: user.Id.ToString());
        await notices.SendAsync(user.Id, SecurityNotice.TwoFactorDisabled, HttpContext.RequestAborted);
        await KeepSessionAsync(user);
        Message = "Two-step sign-in is turned off.";
        await LoadAsync(user);
        return Page();
    }

    /// <summary>Replaces all recovery codes (the old ones stop working). Needs a current code from the app.</summary>
    public async Task<IActionResult> OnPostRecoveryCodesAsync()
    {
        var user = await CurrentUserAsync();
        if (user is null)
        {
            return await SignedOutAsync();
        }
        if (!await userManager.GetTwoFactorEnabledAsync(user))
        {
            return RedirectToPage();
        }
        if (await userManager.IsLockedOutAsync(user) || !await VerifyAuthenticatorCodeAsync(user, Code))
        {
            await RejectAsync(user, "auth.mfa.failure", "bad code while replacing recovery codes", "That code is not valid. Enter the current code from your authenticator app.");
            await LoadAsync(user);
            return Page();
        }

        await userManager.ResetAccessFailedCountAsync(user);
        RecoveryCodes = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, RecoveryCodeCount) ?? []).ToList();
        await audit.WriteAsync("auth.mfa.recovery.regenerated", true, user.Id.ToString(), actorOverride: user.Id.ToString());
        await notices.SendAsync(user.Id, SecurityNotice.RecoveryCodesRegenerated, HttpContext.RequestAborted);
        await KeepSessionAsync(user);
        await LoadAsync(user);
        return Page();
    }

    private async Task<AspNetUser?> CurrentUserAsync()
    {
        var user = await userManager.GetUserAsync(User);
        return user is { IsActive: true } ? user : null;
    }

    private async Task<IActionResult> SignedOutAsync()
    {
        await signInManager.SignOutAsync();
        return RedirectToPage("Login", new { returnUrl = "/Account/Security" });
    }

    private async Task<bool> IsRequiredByPolicyAsync(AspNetUser user) =>
        security.Value.RequireAdminMfa && (await userManager.GetRolesAsync(user)).Any(r => r is AppRoles.SuperAdmin or AppRoles.Admin);

    private async Task LoadAsync(AspNetUser user)
    {
        Enabled = await userManager.GetTwoFactorEnabledAsync(user);
        RequiredByPolicy = await IsRequiredByPolicyAsync(user);
        if (Enabled)
        {
            RecoveryCodesLeft = await userManager.CountRecoveryCodesAsync(user);
        }
        else
        {
            var hadKey = !string.IsNullOrEmpty(await userManager.GetAuthenticatorKeyAsync(user));
            Setup = await AuthenticatorSetup.LoadAsync(userManager, user); // never reached for an account that already has it on
            if (!hadKey)
            {
                await KeepSessionAsync(user); // creating the key rotated the security stamp, which would otherwise end this session
            }
        }
        Code = string.Empty;
        Password = string.Empty;
    }

    /// <summary>A code from the app, accepted once (a replayed or already used code is refused).</summary>
    private Task<bool> VerifyAuthenticatorCodeAsync(AspNetUser user, string input) =>
        authenticator.VerifyAsync(user.Id, input, HttpContext.RequestAborted);

    private async Task<bool> VerifyAuthenticatorOrRecoveryCodeAsync(AspNetUser user, string input)
    {
        if (await VerifyAuthenticatorCodeAsync(user, input))
        {
            return true;
        }
        var recovery = new string(input.Where(c => !char.IsWhiteSpace(c)).ToArray()); // recovery codes keep their dash
        return recovery.Length > 0 && (await userManager.RedeemTwoFactorRecoveryCodeAsync(user, recovery)).Succeeded;
    }

    /// <summary>Wrong proof counts towards the same lockout as a wrong password.</summary>
    private async Task RejectAsync(AspNetUser user, string action, string detail, string message)
    {
        await userManager.AccessFailedAsync(user);
        await audit.WriteAsync(action, false, user.Id.ToString(), detail);
        Error = await userManager.IsLockedOutAsync(user) ? "This account is temporarily locked. Try again later." : message;
    }

    /// <summary>
    /// Changing two-step sign-in rotates the security stamp, and the session cookie is checked against it on every request, so the
    /// current session would end. Re-issue it for the same sign-in: same session id, auth_time and methods (nothing here is a new login).
    /// </summary>
    private Task KeepSessionAsync(AspNetUser user) =>
        signInManager.SignInWithClaimsAsync(user, isPersistent: false, UserSession.From(User).ToClaims());
}
