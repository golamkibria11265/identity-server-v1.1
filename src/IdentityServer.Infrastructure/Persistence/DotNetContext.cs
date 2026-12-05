using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Infrastructure.Persistence;

public class DotNetContext : IdentityDbContext<AspNetUser, AspNetRole, long, IdentityUserClaim<long>, AspNetUserRole, IdentityUserLogin<long>, IdentityRoleClaim<long>, IdentityUserToken<long>>, IDataProtectionKeyContext
{
    public DotNetContext(DbContextOptions<DotNetContext> options)
        : base(options)
    {
    }

    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();
    public DbSet<RolePermission> RolePermissions => Set<RolePermission>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.UseOpenIddict();

        modelBuilder.Entity<AspNetUser>(b =>
        {
            b.HasMany(e => e.Claims).WithOne().HasForeignKey(uc => uc.UserId).IsRequired();
            b.HasMany(e => e.Logins).WithOne().HasForeignKey(ul => ul.UserId).IsRequired();
            b.HasMany(e => e.Tokens).WithOne().HasForeignKey(ut => ut.UserId).IsRequired();
            b.HasMany(e => e.UserRoles).WithOne(e => e.User).HasForeignKey(ur => ur.UserId).IsRequired();
            b.Property(e => e.IsActive).HasDefaultValue(true);
        });

        modelBuilder.Entity<AspNetRole>(b =>
        {
            b.HasMany(e => e.UserRoles).WithOne(e => e.Role).HasForeignKey(ur => ur.RoleId).IsRequired();
        });

        modelBuilder.Entity<RolePermission>(b =>
        {
            b.ToTable("RolePermissions");
            b.HasKey(e => new { e.RoleId, e.Scope });
            // Scope names are case-sensitive in OAuth: "Read" and "read" are different scopes, so compare them bytewise.
            b.Property(e => e.Scope).HasMaxLength(200).IsRequired().UseCollation("Latin1_General_100_BIN2");
            b.HasOne(e => e.Role).WithMany().HasForeignKey(e => e.RoleId).IsRequired().OnDelete(DeleteBehavior.Cascade);
            b.HasIndex(e => e.Scope); // "which roles carry this scope?"
        });

        modelBuilder.Entity<AuditLog>(b =>
        {
            b.ToTable("AuditLogs");
            b.HasKey(e => e.Id);
            b.Property(e => e.Action).HasMaxLength(100).IsRequired();
            b.Property(e => e.ActorId).HasMaxLength(100);
            b.Property(e => e.Target).HasMaxLength(256);
            b.Property(e => e.IpAddress).HasMaxLength(64);
            b.Property(e => e.CorrelationId).HasMaxLength(64);
            b.Property(e => e.Details).HasMaxLength(2000);
            b.HasIndex(e => e.TimestampUtc);
            b.HasIndex(e => new { e.Action, e.TimestampUtc });
            b.HasIndex(e => e.ActorId);
        });
    }
}
