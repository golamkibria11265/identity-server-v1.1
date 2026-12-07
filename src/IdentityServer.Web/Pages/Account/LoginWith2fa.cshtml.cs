using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace IdentityServer.Web.Pages.Account;

/// <summary>Second step of sign-in: a 6-digit code from the authenticator app, or a one-time recovery code.</summary>
[EnableRateLimiting(AppPolicies.AuthRateLimit)]
public sealed class LoginWith2faModel(
    UserManager<AspNetUser> userManager,
    SignInManager<AspNetUser> signInManager,
    IAuditWriter audit,
    IAuthenticatorVerifier authenticator,
    TimeProvider clock) : PageModel
{
    [BindProperty] public string Code { get; set; } = string.Empty;
    [BindProperty] public bool UseRecoveryCode { get; set; }
    public string? ReturnUrl { get; private set; }
    public string? Error { get; private set; }

    public async Task<IActionResult> OnGetAsync(string? returnUrl = null, bool recovery = false)
    {
        ReturnUrl = returnUrl;
        UseRecoveryCode = recovery;
        return await PendingMfa.UserAsync(HttpContext, userManager) is null ? RedirectToPage("Login", new { returnUrl }) : Page();
    }

    public async Task<IActionResult> OnPostAsync(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;
        var user = await PendingMfa.UserAsync(HttpContext, userManager);
        if (user is null)
        {
            return RedirectToPage("Login", new { returnUrl }); // the pending step expired or never happened
        }
        if (await userManager.IsLockedOutAsync(user))
        {
            await audit.WriteAsync("auth.login.locked", false, user.Id.ToString(), "during second factor");
            return Fail("This account is temporarily locked. Try again later.");
        }

        // TOTP: digits only ("123 456" works). Recovery codes keep their dash (Identity stores them as XXXXX-XXXXX).
        var code = UseRecoveryCode
            ? new string(Code.Where(c => !char.IsWhiteSpace(c)).ToArray())
            : new string(Code.Where(char.IsDigit).ToArray());
        var verified = code.Length > 0 && (UseRecoveryCode
            ? (await userManager.RedeemTwoFactorRecoveryCodeAsync(user, code)).Succeeded
            : await authenticator.VerifyAsync(user.Id, code, HttpContext.RequestAborted)); // each code works once (replay guard)

        if (!verified)
        {
            await userManager.AccessFailedAsync(user); // wrong codes count towards the same lockout as wrong passwords
            await audit.WriteAsync("auth.mfa.failure", false, user.Id.ToString(), UseRecoveryCode ? "bad recovery code" : "bad code");
            return Fail(await userManager.IsLockedOutAsync(user)
                ? "This account is temporarily locked. Try again later."
                : UseRecoveryCode ? "That recovery code is not valid or was already used." : "That code is not valid. Enter the current code from your authenticator app.");
        }

        await userManager.ResetAccessFailedCountAsync(user);
        // RFC 8176: "otp" for the authenticator app; a recovery code is still a second factor ("mfa") but not an OTP.
        await PendingMfa.CompleteAsync(HttpContext, signInManager, userManager, audit, clock, user,
            UseRecoveryCode ? ["pwd", "mfa"] : ["pwd", "otp", "mfa"]);
        return LocalRedirect(Url.IsLocalUrl(returnUrl) ? returnUrl! : "/admin");
    }

    private IActionResult Fail(string message)
    {
        Error = message;
        Code = string.Empty;
        return Page();
    }
}
