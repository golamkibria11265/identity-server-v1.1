using Microsoft.AspNetCore.Identity;

namespace IdentityServer.Infrastructure.Persistence.Entities
{
    public class AspNetUserRole : IdentityUserRole<long>
    {
        public virtual AspNetUser? User { get; set; }
        public virtual AspNetRole? Role { get; set; }
    }
}
