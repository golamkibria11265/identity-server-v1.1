namespace IdentityServer.Application.Common;

public static class AppRoles
{
    /// <summary>Exactly one account. Created by the bootstrap seeder, can do everything, can create admins and users.</summary>
    public const string SuperAdmin = "superadmin";
    /// <summary>Created only by the super administrator. Manages ordinary users, cannot touch other admins or platform settings.</summary>
    public const string Admin = "admin";
    public const string User = "user";

    public static readonly string[] All = [SuperAdmin, Admin, User];

    /// <summary>Roles that grant access to the administration panel / privileged APIs.</summary>
    public static readonly string[] Privileged = [SuperAdmin, Admin];
}

public static class AppScopes
{
    /// <summary>Allows service clients (client_credentials) to call the management API.</summary>
    public const string IdentityManage = "identity.manage";
    public const string IdentityApiResource = "identity-api";

    /// <summary>
    /// Baseline for MCP applications: lets an MCP client (for example a Claude connector) sign in and connect. It grants no
    /// tool access; tools are separate scopes that an administrator allows later.
    /// </summary>
    public const string McpConnect = "mcp:connect";

    /// <summary>Scopes owned by the server itself; cannot be edited or deleted through the management API.</summary>
    public static readonly string[] Protected = [IdentityManage, McpConnect];

    /// <summary>
    /// True for API scopes that a user only receives when one of the user's roles allows them (role permissions).
    /// Standard OpenID Connect scopes and <see cref="McpConnect"/> are open to every signed-in user, and
    /// <see cref="IdentityManage"/> follows its own rule (administrators only), so none of those are role-controlled.
    /// </summary>
    public static bool IsRoleControlled(string scope) =>
        !Standard.Contains(scope, StringComparer.OrdinalIgnoreCase) && scope != IdentityManage && scope != McpConnect;

    /// <summary>OIDC scopes registered statically with the server (never stored in the scope table).</summary>
    public static readonly string[] Standard = ["openid", "profile", "email", "phone", "roles", "offline_access"];
}

/// <summary>OAuth 2.1 / RFC 9700 grant set. The password and implicit grants are deliberately not supported.</summary>
public static class AppGrantTypes
{
    public const string AuthorizationCode = "authorization_code";
    public const string ClientCredentials = "client_credentials";
    public const string RefreshToken = "refresh_token";
    /// <summary>RFC 8628 device authorization grant: TVs, POS terminals, CLIs - devices without a usable browser.</summary>
    public const string DeviceCode = "urn:ietf:params:oauth:grant-type:device_code";
    public static readonly string[] All = [AuthorizationCode, ClientCredentials, RefreshToken, DeviceCode];
}

/// <summary>
/// Protocol endpoint paths (relative, no leading slash, as OpenIddict expects). Clients should not hard-code these:
/// they are discovered from /.well-known/openid-configuration.
/// </summary>
public static class ProtocolEndpoints
{
    public const string Authorize = "connect/authorize";
    public const string Token = "connect/token";
    public const string UserInfo = "connect/userinfo";
    public const string EndSession = "connect/endsession";
    public const string Introspect = "connect/introspect";
    public const string Revocation = "connect/revocation";
    /// <summary>RFC 8628 §3.1 device authorization endpoint (the device asks for a user code here).</summary>
    public const string Device = "connect/device";
    /// <summary>RFC 8628 §3.3 verification URI (the user enters the code here, in any browser).</summary>
    public const string Verification = "connect/verify";
    /// <summary>RFC 9126 pushed authorization requests: the client posts the authorization request here and receives a request_uri.</summary>
    public const string PushedAuthorization = "connect/par";
}

public static class AppPolicies
{
    /// <summary>Platform management API (clients, scopes, roles, audit): superadmin role OR identity.manage scope.</summary>
    public const string IdentityAdmin = "IdentityAdmin";
    /// <summary>User management API: superadmin OR admin role OR identity.manage scope. Business rules further limit admins to ordinary users.</summary>
    public const string UserAdmin = "UserAdmin";
    /// <summary>Admin web panel (cookie session): superadmin or admin.</summary>
    public const string AdminPanel = "AdminPanel";
    /// <summary>Platform sections of the admin panel (applications, scopes, roles, audit): superadmin only.</summary>
    public const string SuperAdminPanel = "SuperAdminPanel";
    public const string AuthenticatedUser = "AuthenticatedUser";
    public const string AuthRateLimit = "auth";
}
