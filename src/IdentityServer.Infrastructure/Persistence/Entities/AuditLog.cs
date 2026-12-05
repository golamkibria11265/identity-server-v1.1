namespace IdentityServer.Infrastructure.Persistence.Entities
{
    /// <summary>Append-only security audit trail (Bangladesh Bank ICT security guideline / PCI-DSS req. 10).</summary>
    public class AuditLog
    {
        public long Id { get; set; }
        public DateTime TimestampUtc { get; set; }
        public string Action { get; set; } = string.Empty;
        public bool Success { get; set; }
        public string? ActorId { get; set; }
        public string? Target { get; set; }
        public string? IpAddress { get; set; }
        public string? CorrelationId { get; set; }
        public string? Details { get; set; }
    }
}
