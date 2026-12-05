using IdentityServer.Infrastructure.DependencyInjection;
using IdentityServer.Web.Extensions;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.UseSettingsFilesOnly(); // appsettings.json + appsettings.{Environment}.json only

builder.Services
    .AddInfrastructure(builder.Configuration, builder.Environment)
    .AddOpenIddictServer(builder.Configuration, builder.Environment)
    .AddWebServices()
    .AddSecurityPolicies()
    .AddWebInfrastructure(builder.Configuration, builder.Environment);

builder.Logging.AddJsonConsole(options =>
{
    options.IncludeScopes = true; // carries CorrelationId on every line
    options.UseUtcTimestamp = true;
    options.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
});

var app = builder.Build();
app.UseIdentityServerPipeline();
app.Run();

public partial class Program;
