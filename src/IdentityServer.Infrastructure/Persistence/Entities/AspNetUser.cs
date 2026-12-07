using Microsoft.AspNetCore.Identity;

namespace IdentityServer.Infrastructure.Persistence.Entities
{
    public class AspNetUser : IdentityUser<long>
    {
        public string Name { get; set; } = string.Empty;
        public virtual ICollection<IdentityUserClaim<long>>? Claims { get; set; }
        public virtual ICollection<IdentityUserLogin<long>>? Logins { get; set; }
        public virtual ICollection<IdentityUserToken<long>>? Tokens { get; set; }
        public virtual ICollection<AspNetUserRole>? UserRoles { get; set; }
        public long? TrxLimitPackageId { get; set; } = 0;
        public long? TrxFeePackageId { get; set; } = 0;

        /// <summary>Deactivated users can no longer sign in or refresh tokens.</summary>
        public bool IsActive { get; set; } = true;
        public string? Status { get; set; }

        public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
        public DateTime? LastLoginAtUtc { get; set; }

        /// <summary>
        /// Time step (Unix seconds / 30) of the newest authenticator code accepted for this user. A code for the same or an older
        /// step is refused, so a captured code cannot be replayed (RFC 6238 section 5.2).
        /// </summary>
        public long? LastTotpStep { get; set; }
    }
}
