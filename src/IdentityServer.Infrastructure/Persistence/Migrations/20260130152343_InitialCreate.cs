using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityServer.Infrastructure.Persistence.Migrations
{
    /// <summary>
    /// Historical migration. The original database schema pre-dates migrations, so this only added four columns.
    /// It is now guarded: it is a no-op on an empty database (ProductionHardening creates the whole schema) and
    /// on databases where the columns already exist. Databases that already applied it are unaffected.
    /// </summary>
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            AddColumnIfMissing(migrationBuilder, "IsActive", "bit");
            AddColumnIfMissing(migrationBuilder, "Status", "nvarchar(max)");
            AddColumnIfMissing(migrationBuilder, "TrxFeePackageId", "bigint");
            AddColumnIfMissing(migrationBuilder, "TrxLimitPackageId", "bigint");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(name: "IsActive", table: "AspNetUsers");
            migrationBuilder.DropColumn(name: "Status", table: "AspNetUsers");
            migrationBuilder.DropColumn(name: "TrxFeePackageId", table: "AspNetUsers");
            migrationBuilder.DropColumn(name: "TrxLimitPackageId", table: "AspNetUsers");
        }

        private static void AddColumnIfMissing(MigrationBuilder migrationBuilder, string column, string type) =>
            migrationBuilder.Sql(
                $"IF OBJECT_ID(N'[AspNetUsers]') IS NOT NULL AND COL_LENGTH(N'AspNetUsers', N'{column}') IS NULL " +
                $"ALTER TABLE [AspNetUsers] ADD [{column}] {type} NULL;");
    }
}
