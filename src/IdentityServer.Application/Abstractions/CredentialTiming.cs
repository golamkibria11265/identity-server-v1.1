namespace IdentityServer.Application.Abstractions;

/// <summary>
/// Makes "no such account" cost the same CPU time as "wrong password". Without it, an unknown identifier is answered
/// instantly while a real one takes a password hash, so response time reveals which accounts exist.
/// </summary>
public interface ICredentialTimingGuard
{
    void Equalize(string? password);
}
