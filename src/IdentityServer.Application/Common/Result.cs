namespace IdentityServer.Application.Common;

public enum ErrorKind { Validation, NotFound, Conflict, Forbidden, Unauthorized, Failure }

public sealed record Error(ErrorKind Kind, string Code, string Message, IReadOnlyList<string>? Details = null);

public static class ResultErrors
{
    public static Error Validation(string message, IEnumerable<string>? details = null) =>
        new(ErrorKind.Validation, "validation_failed", message, details?.ToArray());
    public static Error NotFound(string what) => new(ErrorKind.NotFound, "not_found", $"{what} was not found.");
    public static Error Conflict(string message) => new(ErrorKind.Conflict, "conflict", message);
    public static Error Forbidden(string message) => new(ErrorKind.Forbidden, "forbidden", message);
    public static Error Failure(string message, IEnumerable<string>? details = null) =>
        new(ErrorKind.Failure, "operation_failed", message, details?.ToArray());
}

/// <summary>Explicit success/failure outcome so services never throw for expected business errors.</summary>
public class Result
{
    protected Result(bool succeeded, Error? error)
    {
        Succeeded = succeeded;
        Error = error;
    }

    public bool Succeeded { get; }
    public Error? Error { get; }

    public static Result Ok() => new(true, null);
    public static Result Fail(Error error) => new(false, error);
    public static implicit operator Result(Error error) => Fail(error);
}

public sealed class Result<T> : Result
{
    private Result(T? value, bool succeeded, Error? error) : base(succeeded, error) => Value = value;

    public T? Value { get; }

    public static Result<T> Ok(T value) => new(value, true, null);
    public new static Result<T> Fail(Error error) => new(default, false, error);
    public static implicit operator Result<T>(Error error) => Fail(error);
    public static implicit operator Result<T>(T value) => Ok(value);
}
