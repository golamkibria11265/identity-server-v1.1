using IdentityServer.Web.Middleware;
using IdentityServer.Application.Configuration;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Options;

namespace IdentityServer.Web.Extensions;

public static class PipelineExtensions
{
    /// <summary>Order matters: proxy headers -> correlation -> errors -> transport security -> headers -> logging -> routing -> limits -> auth.</summary>
    public static WebApplication UseIdentityServerPipeline(this WebApplication app)
    {
        var security = app.Services.GetRequiredService<IOptions<SecurityOptions>>().Value;

        app.UseForwardedHeaders();
        app.UseMiddleware<UntrustedProxyWarningMiddleware>();
        app.UseMiddleware<CorrelationIdMiddleware>();
        app.UseExceptionHandler();

        if (security.RequireHttps)
        {
            if (!app.Environment.IsDevelopment())
            {
                app.UseHsts();
            }
            app.UseHttpsRedirection();
        }

        app.UseMiddleware<SecurityHeadersMiddleware>();
        app.UseMiddleware<RequestLoggingMiddleware>();
        app.UseStatusCodePages();

        // Only wwwroot/assets is public. Anything else under wwwroot (e.g. a stray *.pfx) is never served.
        var assets = Path.Combine(app.Environment.ContentRootPath, "wwwroot", "assets");
        if (Directory.Exists(assets))
        {
            app.UseStaticFiles(new StaticFileOptions
            {
                FileProvider = new PhysicalFileProvider(assets),
                RequestPath = "/assets"
            });
        }

        if (security.EnableSwagger)
        {
            app.UseSwagger();
            app.UseSwaggerUI(options => options.SwaggerEndpoint("/swagger/v1/swagger.json", "Management API v1"));
        }

        app.UseMiddleware<AuthorizationServerMetadataMiddleware>(); // RFC 8414 alias of the OIDC discovery document (MCP clients)

        app.UseRouting();
        app.UseCors();
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/", () => Results.Redirect("/admin")).ExcludeFromDescription();
        app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false });
        app.MapHealthChecks("/health/ready", new HealthCheckOptions { Predicate = check => check.Tags.Contains("ready") });
        app.MapControllers();
        app.MapRazorPages();
        return app;
    }
}
