using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence.Entities;
using IdentityServer.Web.OAuth;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using OpenIddict.Abstractions;

namespace IdentityServer.Web.Pages.Connect;

/// <summary>
/// Consent screen for third-party applications: the signed-in user sees which application asks for which permissions and
/// approves or denies. An approval is remembered (<see cref="IConsentStore"/>), so the question is asked once per application.
/// The page is reached only through a sealed ticket created by the authorization endpoint.
/// </summary>
[EnableRateLimiting(AppPolicies.AuthRateLimit)]
public sealed class ConsentModel(
    IOpenIddictApplicationManager applications,
    IConsentStore consent,
    ConsentTickets tickets,
    IScopeQueryService scopes,
    IAuditWriter audit,
    UserManager<AspNetUser> userManager) : PageModel
{
    public sealed record ScopeLine(string Name, string Title, string? Description);

    public string? ClientName { get; private set; }
    public IReadOnlyList<ScopeLine> Permissions { get; private set; } = [];
    public string? Error { get; private set; }

    [BindProperty(SupportsGet = true)] public string? Ticket { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        if (User.Identity?.IsAuthenticated != true)
        {
            return SignInFirst();
        }
        if (await ResolveAsync() is not { } ticket)
        {
            return Page();
        }
        await DescribeAsync(ticket);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string? decision)
    {
        if (User.Identity?.IsAuthenticated != true)
        {
            return SignInFirst();
        }
        if (await ResolveAsync() is not { } ticket)
        {
            return Page();
        }

        if (decision == "allow")
        {
            await consent.GrantAsync(ticket.ClientId, ticket.UserId, ticket.Scopes.ToList(), HttpContext.RequestAborted);
            await audit.WriteAsync("consent.grant", true, ticket.ClientId, $"user={ticket.UserId}; scopes=[{string.Join(' ', ticket.Scopes)}]", ct: HttpContext.RequestAborted);
            return LocalRedirect(ticket.ReturnUrl); // the authorization endpoint now finds the consent and issues the code
        }

        await audit.WriteAsync("consent.deny", true, ticket.ClientId, $"user={ticket.UserId}", ct: HttpContext.RequestAborted);

        // RFC 6749 4.1.2.1: tell the application the user said no, but only at an address registered for it, never at one taken from a link.
        var application = await applications.FindByClientIdAsync(ticket.ClientId, HttpContext.RequestAborted);
        if (application is not null && ticket.RedirectUri is { } uri
            && (await applications.GetRedirectUrisAsync(application, HttpContext.RequestAborted)).Contains(uri, StringComparer.Ordinal))
        {
            var query = new Dictionary<string, string?>
            {
                ["error"] = "access_denied",
                ["error_description"] = "The user denied the request.",
                ["state"] = ticket.State
            };
            return Redirect(QueryHelpers.AddQueryString(uri, query.Where(p => p.Value is not null)));
        }
        Error = "You denied the request. You can close this page.";
        return Page();
    }

    /// <summary>The sealed ticket, valid and issued to the signed-in user - or an error shown on the page.</summary>
    private async Task<ConsentTicketData?> ResolveAsync()
    {
        var ticket = tickets.Unprotect(Ticket);
        var user = await userManager.GetUserAsync(User);
        if (ticket is null || user is null || !user.IsActive || ticket.UserId != user.Id.ToString())
        {
            Error = "This approval request is not valid or has expired. Go back to the application and try again.";
            return null;
        }
        return ticket;
    }

    private async Task DescribeAsync(ConsentTicketData ticket)
    {
        var application = await applications.FindByClientIdAsync(ticket.ClientId, HttpContext.RequestAborted);
        ClientName = application is null ? ticket.ClientId : await applications.GetDisplayNameAsync(application, HttpContext.RequestAborted) ?? ticket.ClientId;

        var known = (await scopes.ListAsync(HttpContext.RequestAborted)).ToDictionary(s => s.Name, StringComparer.Ordinal);
        Permissions = ticket.Scopes.Select(name => known.TryGetValue(name, out var scope)
            ? new ScopeLine(name, scope.DisplayName ?? name, scope.Description)
            : new ScopeLine(name, StandardTitle(name), null)).ToList();
    }

    private static string StandardTitle(string scope) => scope switch
    {
        "openid" => "Know who you are",
        "profile" => "See your name and username",
        "email" => "See your email address",
        "phone" => "See your phone number",
        "roles" => "See your roles",
        "offline_access" => "Stay signed in without asking you again",
        _ => scope
    };

    private IActionResult SignInFirst() =>
        Challenge(new AuthenticationProperties { RedirectUri = Request.PathBase + Request.Path + Request.QueryString },
            IdentityConstants.ApplicationScheme);
}
