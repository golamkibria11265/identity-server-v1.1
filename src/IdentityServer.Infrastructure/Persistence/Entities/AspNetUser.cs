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
    }
}
