using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityServer.Web.Pages.Admin.Clients;

public sealed class EditModel(
    IClientQueryService queries,
    IClientCommandService commands,
    IScopeQueryService scopes) : PageModel
{
    public sealed class ClientForm
    {
        public string ClientId { get; set; } = string.Empty;
        public string DisplayName { get; set; } = string.Empty;
        public string ClientType { get; set; } = ClientKind.Confidential;
        public string? ClientSecret { get; set; }
        public string RedirectUris { get; set; } = string.Empty;
        public string PostLogoutRedirectUris { get; set; } = string.Empty;
        public List<string> GrantTypes { get; set; } = [];
        public List<string> Scopes { get; set; } = [];
        public bool AllowIntrospection { get; set; }
        public string? BackchannelLogoutUri { get; set; }
        public string AuthenticationMethod { get; set; } = ClientAuthMethod.ClientSecret;
        public string? JsonWebKeySet { get; set; }
        public bool RequirePushedAuthorization { get; set; }
        public int? AccessTokenLifetimeSeconds { get; set; }
        public bool RequireConsent { get; set; }
    }

    [BindProperty] public ClientForm Input { get; set; } = new();

    public string? ClientIdRoute { get; private set; }
    public bool IsNew => ClientIdRoute is null;
    public IReadOnlyList<string> AvailableScopes { get; private set; } = [];
    public IReadOnlyList<string> Problems { get; private set; } = [];

    /// <summary>Shown once, in the response of the request that created or rotated the secret. Never stored or redirected.</summary>
    public string? IssuedSecret { get; private set; }

    public async Task<IActionResult> OnGetAsync(string? clientId, CancellationToken ct)
    {
        ClientIdRoute = clientId;
        await LoadScopesAsync(ct);
        if (clientId is null)
        {
            Input.GrantTypes = [AppGrantTypes.ClientCredentials];
            return Page();
        }

        var result = await queries.GetAsync(clientId, ct);
        if (!result.Succeeded)
        {
            return NotFound();
        }
        Input = ToForm(result.Value!);
        return Page();
    }

    private static ClientForm ToForm(ClientDto c) => new()
    {
        ClientId = c.ClientId,
        DisplayName = c.DisplayName,
        ClientType = c.ClientType,
        RedirectUris = string.Join(Environment.NewLine, c.RedirectUris),
        PostLogoutRedirectUris = string.Join(Environment.NewLine, c.PostLogoutRedirectUris),
        GrantTypes = c.GrantTypes.ToList(),
        Scopes = c.Scopes.ToList(),
        AllowIntrospection = c.AllowIntrospection,
        BackchannelLogoutUri = c.BackchannelLogoutUri,
        AuthenticationMethod = c.AuthenticationMethod,
        RequirePushedAuthorization = c.RequirePushedAuthorization,
        AccessTokenLifetimeSeconds = c.AccessTokenLifetimeSeconds,
        RequireConsent = c.RequireConsent
    };

    public async Task<IActionResult> OnPostSaveAsync(string? clientId, CancellationToken ct)
    {
        ClientIdRoute = clientId;
        if (clientId is null)
        {
            var created = await commands.RegisterAsync(new RegisterClientRequest
            {
                ClientId = Input.ClientId,
                DisplayName = Input.DisplayName,
                ClientType = Input.ClientType,
                ClientSecret = string.IsNullOrWhiteSpace(Input.ClientSecret) ? null : Input.ClientSecret,
                RedirectUris = Lines(Input.RedirectUris),
                PostLogoutRedirectUris = Lines(Input.PostLogoutRedirectUris),
                GrantTypes = Input.GrantTypes,
                Scopes = Input.Scopes,
                AllowIntrospection = Input.AllowIntrospection,
                BackchannelLogoutUri = Input.BackchannelLogoutUri,
                AuthenticationMethod = Input.ClientType == ClientKind.Public ? null : Input.AuthenticationMethod,
                JsonWebKeySet = string.IsNullOrWhiteSpace(Input.JsonWebKeySet) ? null : Input.JsonWebKeySet,
                RequirePushedAuthorization = Input.RequirePushedAuthorization,
                AccessTokenLifetimeSeconds = Input.AccessTokenLifetimeSeconds,
                RequireConsent = Input.RequireConsent
            }, ct);

            if (!created.Succeeded)
            {
                return await FailAsync(created.Error!, ct);
            }

            // Render the secret directly in this response (no redirect, no TempData) so it never touches a cookie or log.
            IssuedSecret = created.Value!.ClientSecret;
            ClientIdRoute = created.Value.ClientId;
            await LoadScopesAsync(ct);
            TempData["Message"] = "Application registered.";
            return Page();
        }

        var updated = await commands.UpdateAsync(clientId, new UpdateClientRequest
        {
            DisplayName = Input.DisplayName,
            RedirectUris = Lines(Input.RedirectUris),
            PostLogoutRedirectUris = Lines(Input.PostLogoutRedirectUris),
            GrantTypes = Input.GrantTypes,
            Scopes = Input.Scopes,
            AllowIntrospection = Input.AllowIntrospection,
            BackchannelLogoutUri = Input.BackchannelLogoutUri,
            JsonWebKeySet = string.IsNullOrWhiteSpace(Input.JsonWebKeySet) ? null : Input.JsonWebKeySet,
            RequirePushedAuthorization = Input.RequirePushedAuthorization,
            AccessTokenLifetimeSeconds = Input.AccessTokenLifetimeSeconds ?? 0,
            RequireConsent = Input.RequireConsent
        }, ct);

        if (!updated.Succeeded)
        {
            return await FailAsync(updated.Error!, ct);
        }
        TempData["Message"] = "Application saved.";
        return RedirectToPage("Index");
    }

    public async Task<IActionResult> OnPostRotateAsync(string clientId, CancellationToken ct)
    {
        ClientIdRoute = clientId;
        var rotated = await commands.RotateSecretAsync(clientId, ct);
        if (!rotated.Succeeded)
        {
            return await FailAsync(rotated.Error!, ct);
        }
        IssuedSecret = rotated.Value!.ClientSecret;
        await LoadScopesAsync(ct);
        var current = (await queries.GetAsync(clientId, ct)).Value;
        if (current is not null)
        {
            Input = ToForm(current);
        }
        return Page();
    }

    private async Task<IActionResult> FailAsync(Error error, CancellationToken ct)
    {
        Problems = error.Details is { Count: > 0 } ? error.Details : [error.Message];
        await LoadScopesAsync(ct);

        // Client id and type are read-only on an existing application, so the browser never posts them back. Without
        // reloading them the page would show an empty id and treat a public client as confidential (e.g. offering "Rotate secret").
        if (ClientIdRoute is not null)
        {
            var current = (await queries.GetAsync(ClientIdRoute, ct)).Value;
            if (current is not null)
            {
                Input.ClientId = current.ClientId;
                Input.ClientType = current.ClientType;
                if (Input.DisplayName.Length == 0 && Input.GrantTypes.Count == 0)
                {
                    Input = ToForm(current); // nothing usable was posted (e.g. a failed rotate): show the saved state
                }
            }
        }
        return Page();
    }

    private async Task LoadScopesAsync(CancellationToken ct) =>
        AvailableScopes = AppScopes.Standard.Concat((await scopes.ListAsync(ct)).Select(s => s.Name)).Distinct().ToList();

    private static List<string> Lines(string? value) =>
        (value ?? string.Empty).Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
}
