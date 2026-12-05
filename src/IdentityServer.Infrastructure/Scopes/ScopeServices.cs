using System.Collections.Immutable;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using OpenIddict.Abstractions;

namespace IdentityServer.Infrastructure.Scopes;

internal sealed class ScopeQueryService(IOpenIddictScopeManager manager) : IScopeQueryService
{
    public async Task<IReadOnlyList<ScopeDto>> ListAsync(CancellationToken ct = default)
    {
        var result = new List<ScopeDto>();
        await foreach (var scope in manager.ListAsync(null, null, ct))
        {
            result.Add(await MapAsync(scope, ct));
        }
        return result.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<Result<ScopeDto>> GetAsync(string name, CancellationToken ct = default)
    {
        var scope = await manager.FindByNameAsync(name, ct);
        return scope is null ? ResultErrors.NotFound("Scope") : await MapAsync(scope, ct);
    }

    public async Task<IReadOnlyList<string>> ResolveResourcesAsync(IEnumerable<string> scopes, CancellationToken ct = default)
    {
        var resources = new List<string>();
        await foreach (var resource in manager.ListResourcesAsync(scopes.ToImmutableArray(), ct))
        {
            resources.Add(resource);
        }
        return resources.Distinct().ToList();
    }

    private async Task<ScopeDto> MapAsync(object scope, CancellationToken ct)
    {
        var name = await manager.GetNameAsync(scope, ct) ?? string.Empty;
        return new ScopeDto(
            name,
            await manager.GetDisplayNameAsync(scope, ct),
            await manager.GetDescriptionAsync(scope, ct),
            (await manager.GetResourcesAsync(scope, ct)).ToArray(),
            AppScopes.Protected.Contains(name));
    }
}

internal sealed class ScopeCommandService(
    IOpenIddictScopeManager manager,
    IScopeQueryService queries,
    IAuditWriter audit) : IScopeCommandService
{
    public async Task<Result<ScopeDto>> CreateAsync(SaveScopeRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        var name = request.Name.Trim();
        if (AppScopes.Standard.Contains(name, StringComparer.OrdinalIgnoreCase))
        {
            return ResultErrors.Validation($"'{name}' is a standard OpenID Connect scope and cannot be redefined.");
        }
        if (ResourceProblem(request.Resources) is { } problem)
        {
            return problem;
        }
        if (await manager.FindByNameAsync(name, ct) is not null)
        {
            return ResultErrors.Conflict("A scope with this name already exists.");
        }

        var descriptor = new OpenIddictScopeDescriptor
        {
            Name = name,
            DisplayName = request.DisplayName?.Trim(),
            Description = request.Description?.Trim()
        };
        descriptor.Resources.UnionWith(ClientRulesClean(request.Resources));
        await manager.CreateAsync(descriptor, ct);
        await audit.WriteAsync("scope.create", true, name, ct: ct);
        return await queries.GetAsync(name, ct);
    }

    public async Task<Result<ScopeDto>> UpdateAsync(string name, SaveScopeRequest request, CancellationToken ct = default)
    {
        if (RequestValidator.Validate(request) is { } invalid)
        {
            return invalid;
        }
        if (AppScopes.Protected.Contains(name))
        {
            return ResultErrors.Forbidden("This scope is owned by the server and cannot be modified.");
        }
        if (ResourceProblem(request.Resources) is { } problem)
        {
            return problem;
        }
        var scope = await manager.FindByNameAsync(name, ct);
        if (scope is null)
        {
            return ResultErrors.NotFound("Scope");
        }

        var descriptor = new OpenIddictScopeDescriptor();
        await manager.PopulateAsync(descriptor, scope, ct);
        descriptor.DisplayName = request.DisplayName?.Trim();
        descriptor.Description = request.Description?.Trim();
        descriptor.Resources.Clear();
        descriptor.Resources.UnionWith(ClientRulesClean(request.Resources));
        await manager.UpdateAsync(scope, descriptor, ct);
        await audit.WriteAsync("scope.update", true, name, ct: ct);
        return await queries.GetAsync(name, ct);
    }

    public async Task<Result> DeleteAsync(string name, CancellationToken ct = default)
    {
        if (AppScopes.Protected.Contains(name))
        {
            return ResultErrors.Forbidden("This scope is owned by the server and cannot be deleted.");
        }
        var scope = await manager.FindByNameAsync(name, ct);
        if (scope is null)
        {
            return ResultErrors.NotFound("Scope");
        }
        await manager.DeleteAsync(scope, ct);
        await audit.WriteAsync("scope.delete", true, name, ct: ct);
        return Result.Ok();
    }

    private static IEnumerable<string> ClientRulesClean(IEnumerable<string> values) =>
        values.Select(v => v?.Trim() ?? string.Empty).Where(v => v.Length > 0).Distinct(StringComparer.Ordinal);

    private static Error? ResourceProblem(IEnumerable<string> resources)
    {
        var bad = resources.Where(r => !string.IsNullOrWhiteSpace(r) && r.Any(char.IsWhiteSpace)).ToList();
        return bad.Count == 0 ? null : ResultErrors.Validation("Resource names must not contain whitespace.", bad);
    }
}
