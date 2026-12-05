using System.ComponentModel.DataAnnotations;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence.Entities;
using IdentityServer.Infrastructure.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace IdentityServer.Web.Pages.Account;

/// <summary>
/// Interactive login used both by the admin panel and by the authorization-code flow (SSO for all client apps).
/// </summary>
[EnableRateLimiting(AppPolicies.AuthRateLimit)]
public sealed class LoginModel(
    IUserLookup lookup,
    SignInManager<AspNetUser> signInManager,
    UserManager<AspNetUser> userManager,
    IAuditWriter audit,
    ICredentialTimingGuard timing,
    Microsoft.Extensions.Options.IOptions<IdentityServer.Application.Configuration.SecurityOptions> security,
    TimeProvider clock) : PageModel
{
    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ReturnUrl { get; private set; }

    public sealed class InputModel
    {
        [Required, StringLength(256)] public string Identifier { get; set; } = string.Empty;
        [Required, DataType(DataType.Password), StringLength(128)] public string Password { get; set; } = string.Empty;
    }

    public IActionResult OnGet(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;

        // Already signed in (typically the browser's Back button after a successful login): go on instead of showing the
        // form. Not for protocol requests: prompt=login / max_age send an authenticated user here on purpose to
        // re-authenticate, and skipping the form would defeat that (or loop for max_age).
        var isProtocolRequest = returnUrl?.Contains("/connect/", StringComparison.OrdinalIgnoreCase) == true;
        if (User.Identity?.IsAuthenticated == true && !isProtocolRequest)
        {
            return Url.IsLocalUrl(returnUrl) ? LocalRedirect(returnUrl!) : LocalRedirect("/admin");
        }
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;
        if (!ModelState.IsValid)
        {
            return Page();
        }

        var user = await lookup.FindByIdentifierAsync(Input.Identifier, HttpContext.RequestAborted);
        if (user is null || !user.IsActive)
        {
            timing.Equalize(Input.Password); // same cost as a real password check: response time must not reveal which accounts exist
            await audit.WriteAsync("auth.login.failure", false, IdentifierMasker.Mask(Input.Identifier), user is null ? "unknown user" : "inactive user");
            return Fail("Invalid credentials.");
        }

        // Check the password (lockout enforced) and sign in separately, so the session records WHEN the user actually authenticated.
        // OIDC needs that moment for max_age and the ID token's auth_time; the cookie's own timestamp moves on every renewal.
        // The failed-attempt counter is NOT reset by a correct password here (CheckPasswordSignInAsync would do that): when a
        // second factor follows, a password-holder could otherwise alternate "correct password" (reset) with authenticator
        // code guesses and never reach the lockout. The counter is reset only once the whole sign-in has succeeded.
        if (await userManager.IsLockedOutAsync(user))
        {
            await audit.WriteAsync("auth.login.locked", false, user.Id.ToString());
            return Fail("This account is temporarily locked. Try again later.");
        }
        if (!await userManager.CheckPasswordAsync(user, Input.Password))
        {
            await userManager.AccessFailedAsync(user);
            if (await userManager.IsLockedOutAsync(user))
            {
                await audit.WriteAsync("auth.login.locked", false, user.Id.ToString());
                return Fail("This account is temporarily locked. Try again later.");
            }
            await audit.WriteAsync("auth.login.failure", false, user.Id.ToString(), "bad password");
            return Fail("Invalid credentials.");
        }

        // Second factor (PCI-DSS 8.4.2 for administrators): the password alone grants nothing yet.
        if (await PendingMfa.IsRequiredAsync(userManager, user, security.Value))
        {
            await PendingMfa.BeginAsync(HttpContext, user);
            var next = await PendingMfa.IsEnrolledAsync(userManager, user) ? PendingMfa.ChallengePage : PendingMfa.EnrollPage;
            return LocalRedirect(PendingMfa.NextUrl(next, returnUrl, Url));
        }

        await userManager.ResetAccessFailedCountAsync(user);

        // A new session: its own id (sid, for back-channel logout), the moment of authentication and the method (RFC 8176 "pwd").
        await signInManager.SignInWithClaimsAsync(user, isPersistent: false,
            IdentityServer.Web.OAuth.UserSession.Start(clock.GetUtcNow(), "pwd").ToClaims());
        user.LastLoginAtUtc = clock.GetUtcNow().UtcDateTime;
        await userManager.UpdateAsync(user);
        await audit.WriteAsync("auth.login.success", true, user.Id.ToString(), actorOverride: user.Id.ToString());

        // Only local URLs: an open redirect here would be a phishing gift.
        return Url.IsLocalUrl(returnUrl) ? LocalRedirect(returnUrl!) : LocalRedirect("/admin");
    }

    private IActionResult Fail(string message)
    {
        ModelState.AddModelError(string.Empty, message);
        Input.Password = string.Empty;
        return Page();
    }
}
