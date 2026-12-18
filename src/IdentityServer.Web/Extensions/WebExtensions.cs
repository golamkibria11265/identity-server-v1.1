using IdentityServer.Infrastructure.DependencyInjection;
using IdentityServer.Application.Abstractions;
using System.Net;
using System.Threading.RateLimiting;
using IdentityServer.Application.Common;
using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Security;
using IdentityServer.Web.Authorization;
using IdentityServer.Web.Middleware;
using IdentityServer.Application.Configuration;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.OpenApi.Models;
using OpenIddict.Validation.AspNetCore;
using IdentityServer.Web.RateLimiting;
using StackExchange.Redis;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace IdentityServer.Web.Extensions;

public static class WebExtensions
{
    public static IServiceCollection AddSecurityPolicies(this IServiceCollection services)
    {
        services.AddAuthorization(options =>
        {
            // Platform management API (applications, scopes, roles, audit): super administrator, or a trusted
            // service holding identity.manage.
            options.AddPolicy(AppPolicies.IdentityAdmin, policy => policy
                .AddAuthenticationSchemes(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .AddRequirements(new RoleOrScopeRequirement(AppRoles.SuperAdmin)));

            // User management API: super administrator or admin (or trusted service). The services then limit what an
            // admin may do: ordinary users only.
            options.AddPolicy(AppPolicies.UserAdmin, policy => policy
                .AddAuthenticationSchemes(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .AddRequirements(new RoleOrScopeRequirement(AppRoles.SuperAdmin, AppRoles.Admin)));

            // Any signed-in end user (bearer token).
            options.AddPolicy(AppPolicies.AuthenticatedUser, policy => policy
                .AddAuthenticationSchemes(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser());

            // Admin web panel (cookie session): super administrator or admin.
            options.AddPolicy(AppPolicies.AdminPanel, policy => policy
                .AddAuthenticationSchemes(IdentityConstants.ApplicationScheme)
                .RequireAuthenticatedUser()
                .RequireRole(AppRoles.SuperAdmin, AppRoles.Admin));

            // Platform sections of the panel: super administrator only.
            options.AddPolicy(AppPolicies.SuperAdminPanel, policy => policy
                .AddAuthenticationSchemes(IdentityConstants.ApplicationScheme)
                .RequireAuthenticatedUser()
                .RequireRole(AppRoles.SuperAdmin));
        });
        return services;
    }

    public static IServiceCollection AddWebInfrastructure(this IServiceCollection services, IConfiguration configuration, IHostEnvironment env)
    {
        var security = configuration.GetOptions<SecurityOptions>(SecurityOptions.Section);

        services.AddControllers();
        services.AddRazorPages(options =>
        {
            // Everything under /Admin needs an admin-level session; the platform sections additionally need the super administrator.
            options.Conventions.AuthorizeFolder("/Admin", AppPolicies.AdminPanel);
            foreach (var platformSection in new[] { "/Admin/Clients", "/Admin/Scopes", "/Admin/Roles", "/Admin/Audit" })
            {
                options.Conventions.AuthorizeFolder(platformSection, AppPolicies.SuperAdminPanel);
            }
            options.Conventions.AllowAnonymousToFolder("/Account");
        });

        services.AddProblemDetails(options => options.CustomizeProblemDetails = context =>
        {
            context.ProblemDetails.Extensions["traceId"] = context.HttpContext.TraceIdentifier;
            if (context.HttpContext.Items.TryGetValue(RequestContextKeys.CorrelationId, out var id))
            {
                context.ProblemDetails.Extensions["correlationId"] = id;
            }
        });
        services.AddExceptionHandler<GlobalExceptionHandler>();

        services.AddCors(options => options.AddDefaultPolicy(policy =>
        {
            if (security.AllowedOrigins.Length > 0)
            {
                policy.WithOrigins(security.AllowedOrigins).AllowAnyHeader().AllowAnyMethod();
            }
        }));

        services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.ForwardLimit = 1;
            foreach (var proxy in security.KnownProxies)
            {
                if (!IPAddress.TryParse(proxy?.Trim(), out var address))
                {
                    throw new InvalidOperationException($"Security:KnownProxies entry '{proxy}' is not a valid IP address.");
                }
                options.KnownProxies.Add(address);
            }
            foreach (var network in security.KnownNetworks)
            {
                var parts = (network ?? string.Empty).Trim().Split('/');
                if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var prefix)
                    || !int.TryParse(parts[1], out var length)
                    || length < 0 || length > (prefix.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128))
                {
                    throw new InvalidOperationException($"Security:KnownNetworks entry '{network}' is not valid CIDR notation, for example \"172.16.0.0/12\".");
                }
                options.KnownNetworks.Add(new Microsoft.AspNetCore.HttpOverrides.IPNetwork(prefix, length));
            }
        });

        AddRateLimiting(services, security, configuration.GetOptions<RedisOptions>(RedisOptions.Section));
        AddTelemetry(services, configuration.GetOptions<TelemetryOptions>(TelemetryOptions.Section));

        var health = services.AddHealthChecks()
            .AddDbContextCheck<DotNetContext>("database", tags: ["ready"])
            .AddCheck<SigningCertificateHealthCheck>("signing-certificate", tags: ["ready"]);
        if (!string.IsNullOrWhiteSpace(configuration.GetOptions<RedisOptions>(RedisOptions.Section).ConnectionString))
        {
            health.AddCheck<RedisHealthCheck>("redis", tags: ["ready"]);
        }

        services.AddEndpointsApiExplorer();
        services.AddSwaggerGen(options =>
        {
            options.SwaggerDoc("v1", new OpenApiInfo { Title = "Identity Server Management API", Version = "v1" });
            options.DocInclusionPredicate((doc, api) => api.GroupName == doc);
            options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
            {
                Type = SecuritySchemeType.Http,
                Scheme = "bearer",
                BearerFormat = "JWT",
                Description = "Access token from /connect/token"
            });
            options.AddSecurityRequirement(new OpenApiSecurityRequirement
            {
                [new OpenApiSecurityScheme { Reference = new OpenApiReference { Type = ReferenceType.SecurityScheme, Id = "Bearer" } }] = []
            });
        });
        return services;
    }

    private static void AddRateLimiting(IServiceCollection services, SecurityOptions security, RedisOptions redis)
    {
        var shared = !string.IsNullOrWhiteSpace(redis.ConnectionString);
        if (shared)
        {
            // Connects in the background and keeps retrying: the server starts and serves even while Redis is down
            // (the limiters then count per instance, see RedisFixedWindowRateLimiter).
            services.AddSingleton<IConnectionMultiplexer>(_ =>
            {
                var options = ConfigurationOptions.Parse(redis.ConnectionString!);
                options.AbortOnConnectFail = false;
                options.ConnectTimeout = 2_000;
                options.SyncTimeout = 500;
                options.AsyncTimeout = 500;
                return ConnectionMultiplexer.Connect(options);
            });
        }

        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = async (context, ct) =>
            {
                var policy = context.HttpContext.GetEndpoint()?.Metadata.GetMetadata<Microsoft.AspNetCore.RateLimiting.EnableRateLimitingAttribute>()?.PolicyName ?? "global";
                IdentityMetrics.RateLimitRejections.Add(1, new KeyValuePair<string, object?>("policy", policy));
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                {
                    context.HttpContext.Response.Headers.RetryAfter = ((int)retryAfter.TotalSeconds).ToString();
                }
                context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                await context.HttpContext.Response.WriteAsJsonAsync(new ProblemDetails
                {
                    Status = StatusCodes.Status429TooManyRequests,
                    Title = "Too many requests. Retry later."
                }, ct);
            };

            static string Client(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            static RateLimiter SharedLimiter(HttpContext context, RedisOptions redis, string policy, string key, int permits) =>
                new RedisFixedWindowRateLimiter(
                    context.RequestServices.GetRequiredService<IConnectionMultiplexer>(), redis.KeyPrefix, policy, key, permits, TimeSpan.FromMinutes(1),
                    context.RequestServices.GetRequiredService<TimeProvider>(),
                    context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger<RedisFixedWindowRateLimiter>());

            options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
            {
                if (context.Request.Path.StartsWithSegments("/health"))
                {
                    return RateLimitPartition.GetNoLimiter("health");
                }
                return shared
                    ? RateLimitPartition.Get(Client(context), key => SharedLimiter(context, redis, "global", key, security.GlobalRateLimitPerMinute))
                    : RateLimitPartition.GetFixedWindowLimiter(Client(context), _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = security.GlobalRateLimitPerMinute,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0
                    });
            });

            // Credential-handling endpoints (token, authorize, login, password reset) get a much tighter budget.
            options.AddPolicy(AppPolicies.AuthRateLimit, context => shared
                ? RateLimitPartition.Get("auth:" + Client(context), key => SharedLimiter(context, redis, "auth", key, security.AuthRateLimitPerMinute))
                : RateLimitPartition.GetFixedWindowLimiter("auth:" + Client(context), _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = security.AuthRateLimitPerMinute,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0
                }));
        });
    }

    /// <summary>Exports traces and metrics over OTLP when an endpoint is configured; otherwise nothing is added.</summary>
    private static void AddTelemetry(IServiceCollection services, TelemetryOptions telemetry)
    {
        if (string.IsNullOrWhiteSpace(telemetry.OtlpEndpoint))
        {
            return;
        }
        var endpoint = new Uri(telemetry.OtlpEndpoint);
        services.AddOpenTelemetry()
            .ConfigureResource(resource => resource.AddService(telemetry.ServiceName))
            .WithTracing(tracing => tracing
                .AddAspNetCoreInstrumentation(o => o.Filter = context => !context.Request.Path.StartsWithSegments("/health"))
                .AddOtlpExporter(o => o.Endpoint = endpoint))
            .WithMetrics(metrics => metrics
                .AddAspNetCoreInstrumentation()
                .AddMeter(IdentityMetrics.MeterName)
                .AddOtlpExporter(o => o.Endpoint = endpoint));
    }
}
