using IdentityServer.Infrastructure.Persistence.Entities;
using IdentityServer.Web.OAuth;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Account;

public sealed class LogoutModel(SignInManager<AspNetUser> signInManager, IBackchannelLogout backchannelLogout) : PageModel
{
    /// <summary>True when this page is opened while a session is still active (for example with the browser's Back button).</summary>
    public bool StillSignedIn { get; private set; }

    public void OnGet() => StillSignedIn = User.Identity?.IsAuthenticated == true;

    // POST only (antiforgery-protected) so a third-party page cannot sign users out with an <img> tag.
    public async Task<IActionResult> OnPostAsync()
    {
        // Same single sign-out as /connect/endsession: tell every application this session signed in to, revoke its tokens.
        await backchannelLogout.EndSessionAsync(User, HttpContext.RequestAborted);
        await signInManager.SignOutAsync();
        return RedirectToPage();
    }
}
