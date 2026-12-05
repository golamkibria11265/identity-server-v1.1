using Microsoft.AspNetCore.Identity;

namespace IdentityServer.Infrastructure.Persistence.Entities
{
    public class AspNetRole : IdentityRole<long>
    {
        public virtual ICollection<AspNetUserRole>? UserRoles { get; set; }
    }
}
