using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityServer.Infrastructure.Persistence.Migrations
{
    /// <summary>
    /// Idempotent by design so the SAME migration is safe on both kinds of database:
    ///  - empty database  : creates the complete schema (Identity, OpenIddict, audit log, data-protection keys);
    ///  - existing database: adds only what is new (AuditLogs, DataProtectionKeys, CreatedAtUtc, LastLoginAtUtc,
    ///    IsActive NOT NULL) and never touches existing data apart from treating NULL IsActive as active.
    /// Back up the database before applying to production.
    /// </summary>
    public partial class ProductionHardening : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // 1) Empty database: build everything from the model.
            var fresh = FreshSchema.Sql.Replace("'", "''");
            migrationBuilder.Sql(
                "IF OBJECT_ID(N'[AspNetUsers]') IS NULL BEGIN " +
                $"DECLARE @sql nvarchar(max) = N'{fresh}'; EXEC(@sql); END");

            // 2) Existing database: additive, guarded changes.
            migrationBuilder.Sql(@"
IF COL_LENGTH(N'AspNetUsers', N'CreatedAtUtc') IS NULL
BEGIN
    ALTER TABLE [AspNetUsers] ADD [CreatedAtUtc] datetime2 NOT NULL CONSTRAINT [DF_AspNetUsers_CreatedAtUtc_Tmp] DEFAULT (SYSUTCDATETIME());
    ALTER TABLE [AspNetUsers] DROP CONSTRAINT [DF_AspNetUsers_CreatedAtUtc_Tmp];
END");

            migrationBuilder.Sql(@"
IF COL_LENGTH(N'AspNetUsers', N'LastLoginAtUtc') IS NULL
    ALTER TABLE [AspNetUsers] ADD [LastLoginAtUtc] datetime2 NULL;");

            // IsActive was nullable and never enforced; NULL must keep meaning 'can sign in'.
            migrationBuilder.Sql(@"
IF EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID(N'[AspNetUsers]') AND name = N'IsActive' AND is_nullable = 1)
BEGIN
    UPDATE [AspNetUsers] SET [IsActive] = 1 WHERE [IsActive] IS NULL;
    DECLARE @df nvarchar(256) = (
        SELECT d.name FROM sys.default_constraints d
        JOIN sys.columns c ON c.default_object_id = d.object_id AND c.object_id = d.parent_object_id
        WHERE d.parent_object_id = OBJECT_ID(N'[AspNetUsers]') AND c.name = N'IsActive');
    IF @df IS NOT NULL EXEC(N'ALTER TABLE [AspNetUsers] DROP CONSTRAINT [' + @df + N']');
    ALTER TABLE [AspNetUsers] ALTER COLUMN [IsActive] bit NOT NULL;
    ALTER TABLE [AspNetUsers] ADD DEFAULT CAST(1 AS bit) FOR [IsActive];
END");

            migrationBuilder.Sql(@"
IF OBJECT_ID(N'[AuditLogs]') IS NULL
BEGIN
    CREATE TABLE [AuditLogs] (
        [Id] bigint NOT NULL IDENTITY,
        [TimestampUtc] datetime2 NOT NULL,
        [Action] nvarchar(100) NOT NULL,
        [Success] bit NOT NULL,
        [ActorId] nvarchar(100) NULL,
        [Target] nvarchar(256) NULL,
        [IpAddress] nvarchar(64) NULL,
        [CorrelationId] nvarchar(64) NULL,
        [Details] nvarchar(2000) NULL,
        CONSTRAINT [PK_AuditLogs] PRIMARY KEY ([Id]));
    CREATE INDEX [IX_AuditLogs_ActorId] ON [AuditLogs] ([ActorId]);
    CREATE INDEX [IX_AuditLogs_Action_TimestampUtc] ON [AuditLogs] ([Action], [TimestampUtc]);
    CREATE INDEX [IX_AuditLogs_TimestampUtc] ON [AuditLogs] ([TimestampUtc]);
END");

            migrationBuilder.Sql(@"
IF OBJECT_ID(N'[DataProtectionKeys]') IS NULL
    CREATE TABLE [DataProtectionKeys] (
        [Id] int NOT NULL IDENTITY,
        [FriendlyName] nvarchar(max) NULL,
        [Xml] nvarchar(max) NULL,
        CONSTRAINT [PK_DataProtectionKeys] PRIMARY KEY ([Id]));");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("IF OBJECT_ID(N'[AuditLogs]') IS NOT NULL DROP TABLE [AuditLogs];");
            migrationBuilder.Sql("IF OBJECT_ID(N'[DataProtectionKeys]') IS NOT NULL DROP TABLE [DataProtectionKeys];");
            migrationBuilder.Sql("IF COL_LENGTH(N'AspNetUsers', N'LastLoginAtUtc') IS NOT NULL ALTER TABLE [AspNetUsers] DROP COLUMN [LastLoginAtUtc];");
            migrationBuilder.Sql("IF COL_LENGTH(N'AspNetUsers', N'CreatedAtUtc') IS NOT NULL ALTER TABLE [AspNetUsers] DROP COLUMN [CreatedAtUtc];");
        }
    }
}
