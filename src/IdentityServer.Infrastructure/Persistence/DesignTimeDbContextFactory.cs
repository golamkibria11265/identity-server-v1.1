using IdentityServer.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace IdentityServer.Infrastructure.Persistence;

/// <summary>
/// Lets `dotnet ef` work without booting the whole host (which requires production secrets).
/// The connection string comes from the web project's appsettings.json + appsettings.{Environment}.json, like the app itself.
/// The environment is Development unless you pass it after `--`:  dotnet ef ... -- --environment Production
/// </summary>
public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<DotNetContext>
{
    private const string FallbackConnection = "Server=(localdb)\\mssqllocaldb;Database=IdentityServerDesignTime;Trusted_Connection=True";

    public DotNetContext CreateDbContext(string[] args)
    {
        var configuration = new ConfigurationBuilder()
            .SetBasePath(SettingsDirectory())
            .AddJsonFile("appsettings.json", optional: true)
            .AddJsonFile($"appsettings.{EnvironmentName(args)}.json", optional: true)
            .Build();

        var options = new DbContextOptionsBuilder<DotNetContext>()
            .UseSqlServer(configuration.GetConnectionString("DefaultConnection") ?? FallbackConnection)
            .UseOpenIddict()
            .Options;
        return new DotNetContext(options);
    }

    private static string EnvironmentName(string[] args)
    {
        var index = Array.FindIndex(args, a => string.Equals(a, "--environment", StringComparison.OrdinalIgnoreCase));
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : "Development";
    }

    private static string SettingsDirectory()
    {
        for (var dir = new DirectoryInfo(Directory.GetCurrentDirectory()); dir is not null; dir = dir.Parent)
        {
            var web = Path.Combine(dir.FullName, "src", "IdentityServer.Web");
            if (File.Exists(Path.Combine(web, "appsettings.json"))) return web;
            if (File.Exists(Path.Combine(dir.FullName, "appsettings.json"))) return dir.FullName;
        }
        return Directory.GetCurrentDirectory();
    }
}
