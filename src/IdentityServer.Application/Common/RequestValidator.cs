using System.ComponentModel.DataAnnotations;

namespace IdentityServer.Application.Common;

/// <summary>
/// Services re-validate their inputs so invariants hold no matter which caller (API, admin panel, seeder) invokes them.
/// </summary>
public static class RequestValidator
{
    public static Error? Validate(object request)
    {
        var results = new List<ValidationResult>();
        var context = new ValidationContext(request);
        if (Validator.TryValidateObject(request, context, results, validateAllProperties: true))
        {
            return null;
        }
        return ResultErrors.Validation("One or more validation errors occurred.",
            results.Select(r => r.ErrorMessage ?? "Invalid value."));
    }
}

public static class Constants
{
    public const string PhonePattern = @"^\+?[0-9]{8,15}$";
}
