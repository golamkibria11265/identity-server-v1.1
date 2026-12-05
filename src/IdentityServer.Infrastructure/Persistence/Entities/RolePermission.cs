namespace IdentityServer.Infrastructure.Persistence.Entities
{
    /// <summary>
    /// One row = the role may receive this OAuth scope in a token (role-based access control at the authorization server).
    /// No row = the scope is off for that role. The effective scopes of a user token are the requested scopes, limited to
    /// what the application is allowed and what the user's roles allow. Deleting a role deletes its rows.
    /// </summary>
    public class RolePermission
    {
        public long RoleId { get; set; }

        /// <summary>Scope name exactly as registered (OAuth scope names are case-sensitive).</summary>
        public string Scope { get; set; } = string.Empty;

        public virtual AspNetRole? Role { get; set; }
    }
}
