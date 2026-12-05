namespace IdentityServer.Application.Abstractions;

/// <summary>Keys shared between the web pipeline (which sets them) and infrastructure (which reads them).</summary>
public static class RequestContextKeys
{
    public const string CorrelationId = "CorrelationId";
}
