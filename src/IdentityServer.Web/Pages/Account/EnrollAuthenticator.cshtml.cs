using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace IdentityServer.Web.Pages.Account;

/// <summary>
/// First sign-in of an account that must use two-step sign-in: add the key to an authenticator app (RFC 6238 TOTP),
/// prove it works with one code, receive recovery codes once, and only then get a session.
/// </summary>
[EnableRateLimiting(AppPolicies.AuthRateLimit)]
public sealed class EnrollAuthenticatorModel(
    UserManager<AspNetUser> userManager,
    SignInManager<AspNetUser> signInManager,
    IAuditWriter audit,
    IAuthenticatorVerifier authenticator,
    ISecurityNotices notices,
    TimeProvider clock) : PageModel
{
    [BindProperty] public string Code { get; set; } = string.Empty;
    public string? ReturnUrl { get; private set; }
    public string? QrDataUri { get; private set; }
    public string? RawKey { get; private set; }
    public string? SharedKey { get; private set; }
    public string? AuthenticatorUri { get; private set; }
    public string? Error { get; private set; }

    /// <summary>Shown exactly once, in the response that finished enrolment. Never stored in a cookie, TempData or log.</summary>
    public IReadOnlyList<string>? RecoveryCodes { get; private set; }

    public string ContinueUrl => Url.IsLocalUrl(ReturnUrl) ? ReturnUrl! : "/admin";

    public async Task<IActionResult> OnGetAsync(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;
        var user = await PendingMfa.UserAsync(HttpContext, userManager);
        if (user is null)
        {
            return RedirectToPage("Login", new { returnUrl });
        }
        if (await PendingMfa.IsEnrolledAsync(userManager, user))
        {
            return LocalRedirect(PendingMfa.NextUrl(PendingMfa.ChallengePage, returnUrl, Url)); // already set up: never show the key again
        }
        await LoadKeyAsync(user);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;
        var user = await PendingMfa.UserAsync(HttpContext, userManager);
        if (user is null)
        {
            return RedirectToPage("Login", new { returnUrl });
        }
        if (await PendingMfa.IsEnrolledAsync(userManager, user))
        {
            return LocalRedirect(PendingMfa.NextUrl(PendingMfa.ChallengePage, returnUrl, Url));
        }

        if (!await authenticator.VerifyAsync(user.Id, Code, HttpContext.RequestAborted))
        {
            await userManager.AccessFailedAsync(user);
            await audit.WriteAsync("auth.mfa.failure", false, user.Id.ToString(), "bad code during enrolment");
            Error = await userManager.IsLockedOutAsync(user)
                ? "This account is temporarily locked. Try again later."
                : "That code is not valid. Check the time on your phone and enter the current code.";
            Code = string.Empty;
            await LoadKeyAsync(user);
            return Page();
        }

        await userManager.SetTwoFactorEnabledAsync(user, true);
        await userManager.ResetAccessFailedCountAsync(user);
        RecoveryCodes = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 10) ?? []).ToList();
        await audit.WriteAsync("auth.mfa.enrolled", true, user.Id.ToString(), actorOverride: user.Id.ToString());
        await notices.SendAsync(user.Id, SecurityNotice.TwoFactorEnabled, HttpContext.RequestAborted);
        await PendingMfa.CompleteAsync(HttpContext, signInManager, userManager, audit, clock, user, "pwd", "otp", "mfa");
        return Page();
    }

    private async Task LoadKeyAsync(AspNetUser user)
    {
        var setup = await AuthenticatorSetup.LoadAsync(userManager, user);
        RawKey = setup.RawKey;
        SharedKey = setup.SharedKey;
        AuthenticatorUri = setup.AuthenticatorUri;
        QrDataUri = setup.QrDataUri;
    }
}
