# syntax=docker/dockerfile:1
# Build from the repository root:  docker build -f deploy/Dockerfile -t identity-server .
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src

# Restore first (cached layer) using only the project files.
COPY Directory.Build.props ./
COPY src/IdentityServer.Application/IdentityServer.Application.csproj           src/IdentityServer.Application/
COPY src/IdentityServer.Infrastructure/IdentityServer.Infrastructure.csproj     src/IdentityServer.Infrastructure/
COPY src/IdentityServer.Web/IdentityServer.Web.csproj                           src/IdentityServer.Web/
RUN dotnet restore src/IdentityServer.Web/IdentityServer.Web.csproj

COPY src/ src/
RUN dotnet publish src/IdentityServer.Web/IdentityServer.Web.csproj -c Release -o /app/publish --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS final
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /app/publish .

# Configuration comes only from appsettings.json + appsettings.Production.json. docker-compose mounts the real
# Production file (settings and secrets) at /app/appsettings.Production.json; the app reads nothing from environment variables.
# ASPNETCORE_ENVIRONMENT only names the environment (which file to read); the DOTNET_* lines are runtime tuning, not app settings.
ENV ASPNETCORE_ENVIRONMENT=Production \
    DOTNET_EnableDiagnostics=0 \
    DOTNET_gcServer=0

# Run as the built-in non-root user. Plain HTTP inside the container; a reverse proxy terminates TLS.
USER $APP_UID
EXPOSE 5010
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl --fail --silent http://localhost:5010/health/live || exit 1
ENTRYPOINT ["dotnet", "IdentityServerApi.dll"]
