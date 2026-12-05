using IdentityServer.Application.Common;
using Microsoft.AspNetCore.Authorization;
using OpenIddict.Abstractions;

namespace IdentityServer.Web.Authorization;

/// <summary>
/// Management API access: a token carrying the identity.manage scope, issued either to a trusted service
/// (client_credentials) or to a user who also holds one of the listed roles. A role alone is not enough: every
/// user token carries roles, and a token issued for some other application must not administer this server.
/// </summary>
public sealed class RoleOrScopeRequirement(params string[] roles) : IAuthorizationRequirement
{
    public IReadOnlyList<string> Roles { get; } = roles;
}

internal sealed class RoleOrScopeHandler : AuthorizationHandler<RoleOrScopeRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, RoleOrScopeRequirement requirement)
    {
        if (TokenPrincipal.CanManage(context.User, requirement.Roles, p => p.HasScope(AppScopes.IdentityManage)))
        {
            context.Succeed(requirement);
        }
        return Task.CompletedTask;
    }
}
