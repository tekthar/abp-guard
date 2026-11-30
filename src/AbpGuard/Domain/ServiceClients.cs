using System.Security.Cryptography;
using Volo.Abp.Domain.Entities;

namespace AbpGuard.Domain;

/// <summary>
/// A service client (0.11.0, docs/service-clients.md): a confidential OAuth client bound to one service account, which
/// another server uses to take short access tokens as that account (client credentials). It carries a personal token's
/// limits. Its secret is shown once and kept as its SHA-256; while a new one beds in, the previous one works until its
/// overlap ends, so there are never more than two. Its OpenIddict application row exists only for the token endpoint.
/// </summary>
public class ServiceClient : Entity<Guid>
{
    /// <summary>How many recent addresses the row keeps, to audit a token from a new one.</summary>
    public const int RecentAddressCount = 5;

    protected ServiceClient()
    {
    }

    public ServiceClient(Guid id, Guid accountId, string name, string clientId, Guid applicationId, string secretHash, string secretPrefix, string access,
        List<Guid>? resourceIds, List<string>? tools, Guid createdBy, DateTime now)
        : base(id)
    {
        AccountId = accountId;
        Name = name;
        ClientId = clientId;
        ApplicationId = applicationId;
        SecretHash = secretHash;
        SecretPrefix = secretPrefix;
        SecretMadeAt = now;
        Access = access;
        ResourceIds = resourceIds;
        Tools = tools;
        CreatedBy = createdBy;
        CreatedAt = now;
    }

    public Guid AccountId { get; private set; }

    /// <summary>Unique within its account, ignoring case; 1 to 100 characters.</summary>
    public string Name { get; private set; } = null!;

    /// <summary><c>svc_</c> and 20 random base32 characters. Not a secret: it shows in lists and logs.</summary>
    public string ClientId { get; private set; } = null!;

    /// <summary>Its OpenIddict application's id: the token endpoint's client, whose tokens are its.</summary>
    public Guid ApplicationId { get; private set; }

    /// <summary>SHA-256 of the current secret, in hex.</summary>
    public string SecretHash { get; private set; } = null!;

    /// <summary>The secret's prefix and its first 8 characters after it, to recognise it in a list.</summary>
    public string SecretPrefix { get; private set; } = null!;

    public DateTime SecretMadeAt { get; private set; }

    /// <summary>The secret before the current one, valid until <see cref="PreviousSecretEndsAt"/>; null when there's none.</summary>
    public string? PreviousSecretHash { get; private set; }

    public DateTime? PreviousSecretEndsAt { get; private set; }

    /// <summary><see cref="TokenAccess.Read"/> or <see cref="TokenAccess.Write"/>.</summary>
    public string Access { get; private set; } = null!;

    /// <summary>The resources its tokens are limited to; null for everything the account may use.</summary>
    public List<Guid>? ResourceIds { get; private set; }

    /// <summary>The tools its tokens may use; null for every tool the account may use.</summary>
    public List<string>? Tools { get; private set; }

    public DateTime CreatedAt { get; private set; }

    /// <summary>The person who made it (an admin, or whoever the host acted for).</summary>
    public Guid CreatedBy { get; private set; }

    public DateTime? LastUsedAt { get; private set; }

    /// <summary>The address of the server that last took a token: the client's, not a person's.</summary>
    public string? LastUsedFrom { get; private set; }

    /// <summary>The last addresses tokens were taken from, newest first, at most <see cref="RecentAddressCount"/>.</summary>
    public List<string> RecentAddresses { get; private set; } = [];

    /// <summary>
    /// A deliberate lock, an admin's or the host's: no address gets a token until then. Wrong secrets don't set it. They
    /// lock only the address they came from (ServiceClientGrant), as the client ID isn't secret and anyone could otherwise
    /// keep the real server out.
    /// </summary>
    public DateTime? LockedUntil { get; private set; }

    /// <summary>Whether the previous secret still works.</summary>
    public bool HasPreviousSecret(DateTime now) => PreviousSecretHash is not null && PreviousSecretEndsAt > now;

    public bool IsLocked(DateTime now) => LockedUntil > now;

    /// <summary>
    /// A new secret in place of the current one. The current one stays valid for <paramref name="overlap"/> (none ends
    /// it at once, as when it leaked); a previous one still in its overlap ends now, so never more than two work.
    /// </summary>
    public void ReplaceSecret(string secretHash, string secretPrefix, TimeSpan overlap, DateTime now)
    {
        (PreviousSecretHash, PreviousSecretEndsAt) = overlap > TimeSpan.Zero ? (SecretHash, now + overlap) : ((string?)null, (DateTime?)null);
        (SecretHash, SecretPrefix, SecretMadeAt) = (secretHash, secretPrefix, now);
    }

    /// <summary>Ends the previous secret now, for a holder that has switched over early. False when there was none.</summary>
    public bool EndPreviousSecret(DateTime now)
    {
        bool had = HasPreviousSecret(now);
        (PreviousSecretHash, PreviousSecretEndsAt) = (null, null);
        return had;
    }

    /// <summary>A deliberate lock until then: no address gets a token, and its live tokens stop. Locking again replaces the time.</summary>
    public void Lock(DateTime until) => LockedUntil = until;

    /// <summary>Clears a deliberate lock. False when it wasn't locked.</summary>
    public bool Unlock(DateTime now)
    {
        bool was = IsLocked(now);
        LockedUntil = null;
        return was;
    }

    /// <summary>
    /// Which of its secrets this hash is: the current one, the previous one within its overlap, or neither. Both are
    /// compared whatever the first gives, in fixed time, so the answer's timing says nothing about either.
    /// </summary>
    public SecretMatch Match(string secretHash, DateTime now)
    {
        bool current = SameHash(secretHash, SecretHash);
        bool previous = SameHash(secretHash, PreviousSecretHash ?? SecretHash) && HasPreviousSecret(now);
        return current ? SecretMatch.Current : previous ? SecretMatch.Previous : SecretMatch.None;
    }

    private static bool SameHash(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(a), System.Text.Encoding.ASCII.GetBytes(b));
}

/// <summary>Which of a service client's secrets was given.</summary>
public enum SecretMatch
{
    None,
    Current,
    Previous,
}
