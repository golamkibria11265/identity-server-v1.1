using IdentityServer.Application.Common;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IdentityServer.Web.Controllers.V1;

/// <summary>
/// Maps application <see cref="Result"/> values to proper HTTP semantics. Errors are RFC 9457 problem details served as
/// application/problem+json (no [Produces("application/json")] here: it would override that media type).
/// </summary>
[ApiController]
[ApiExplorerSettings(GroupName = "v1")]
public abstract class V1ApiController : ControllerBase
{
    protected IActionResult Respond(Result result, Func<IActionResult>? onSuccess = null) =>
        result.Succeeded ? onSuccess?.Invoke() ?? NoContent() : ToProblem(result.Error!);

    protected IActionResult Respond<T>(Result<T> result, Func<T, IActionResult>? onSuccess = null) =>
        result.Succeeded ? onSuccess?.Invoke(result.Value!) ?? Ok(result.Value) : ToProblem(result.Error!);

    protected IActionResult ToProblem(Error error)
    {
        var status = error.Kind switch
        {
            ErrorKind.Validation => StatusCodes.Status400BadRequest,
            ErrorKind.NotFound => StatusCodes.Status404NotFound,
            ErrorKind.Conflict => StatusCodes.Status409Conflict,
            ErrorKind.Forbidden => StatusCodes.Status403Forbidden,
            ErrorKind.Unauthorized => StatusCodes.Status401Unauthorized,
            _ => StatusCodes.Status400BadRequest
        };

        // The factory adds the RFC 9110 "type" link, traceId and correlationId, exactly like the automatic 400 responses.
        var problem = ProblemDetailsFactory.CreateProblemDetails(HttpContext, statusCode: status, title: error.Message);
        problem.Extensions["code"] = error.Code;
        if (error.Details is { Count: > 0 })
        {
            problem.Extensions["errors"] = error.Details;
        }
        return new ObjectResult(problem) { StatusCode = status, ContentTypes = { "application/problem+json" } };
    }
}

/// <summary>Base for endpoints reserved for administrators and trusted service clients (identity.manage).</summary>
[Authorize(Policy = AppPolicies.IdentityAdmin)]
public abstract class AdminApiController : V1ApiController;

/// <summary>Base for the user-management endpoints: admins may call them, but the services restrict them to ordinary users.</summary>
[Authorize(Policy = AppPolicies.UserAdmin)]
public abstract class UserAdminApiController : V1ApiController;
