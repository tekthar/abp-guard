namespace AbpGuard;

/// <summary>
/// A service client to make for a service account (not an agent's): its name, unique within the account ignoring case
/// (1 to 100 characters), and the same limits a personal token takes: read or write ("read", "write"), the resources
/// it's limited to (the host's projects, say; none for all) and the tools (none for all). Members are added by name, so
/// hosts keep building it as fields are added.
/// </summary>
public sealed record ServiceClientInput(Guid AccountId, string Name)
{
    public string Access { get; init; } = "read";

    public IReadOnlyList<Guid>? ResourceIds { get; init; }

    public IReadOnlyList<string>? Tools { get; init; }
}

/// <summary>
/// A service client as a list shows it: never its secret. <see cref="Id"/> is Guard's; <see cref="ClientId"/>
/// (<c>svc_…</c>) is what the server holding it sends to the token endpoint. <see cref="PreviousSecretEndsAt"/> is
/// set while the secret before the current one still works.
/// </summary>
public sealed record ServiceClientInfo(
    Guid Id, Guid AccountId, string Name, string ClientId, string SecretPrefix, string Access,
    IReadOnlyList<Guid>? ResourceIds, IReadOnlyList<string>? Tools,
    DateTime CreatedAt, DateTime SecretMadeAt, DateTime? PreviousSecretEndsAt,
    DateTime? LastUsedAt, string? LastUsedFrom, DateTime? LockedUntil);

/// <summary>A client just made, or its secret just replaced: the only time the secret (<c>gss_…</c>) is given.</summary>
public sealed record NewServiceClientSecret(ServiceClientInfo Client, string Secret);

/// <summary>
/// A client whose own secret <see cref="IServiceClients.CheckSecretAsync"/> accepted, and whether it was the previous one,
/// still in its overlap: a host may take that one for reading and refuse it for what only the current holder may do.
/// </summary>
public sealed record CheckedServiceClient(ServiceClientInfo Client, bool PreviousSecret);

/// <summary>
/// Service clients (0.11.0): another server takes short access tokens as a service account, with OAuth's client
/// credentials, for as long as the link lasts. Each call is audited as whoever the host acts for; the host decides who
/// may ask and which step-up it takes. Off unless the site turns on <c>Guard:Features:ServiceClients</c>: then making a
/// client or a secret is refused, while listing, ending a secret, unlocking and deleting still work.
/// </summary>
public interface IServiceClients
{
    /// <summary>
    /// Makes a client for an active service account, with its first secret. Refused like a personal token: a bad name,
    /// access, resource or tool; and a name the account's clients already use, or more than the site allows an account
    /// (50 by default).
    /// </summary>
    Task<NewServiceClientSecret> CreateAsync(ServiceClientInput input, CancellationToken cancellationToken = default);

    /// <summary>The service account's clients, by name.</summary>
    Task<IReadOnlyList<ServiceClientInfo>> ListAsync(Guid accountId, CancellationToken cancellationToken = default);

    /// <summary>The client with this client ID (<c>svc_…</c>), or null.</summary>
    Task<ServiceClientInfo?> FindAsync(string clientId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Checks a client's own secret, for a host's endpoints where the server holding it acts on its own credentials (a new
    /// secret, ending its link): proof that it holds the secret, which a token alone isn't, since a leaked token would
    /// otherwise mint a secret that outlives it. Checked as the token endpoint checks it: the switch on, the address not
    /// blocked or locked out of the client, the client not held, its account active, the current secret or the previous
    /// one within its overlap; a wrong secret or an ID that isn't a client's counts against the address. The client, or
    /// null with nothing saying why, which the host answers as the token endpoint does (401 <c>invalid_client</c>).
    /// </summary>
    Task<CheckedServiceClient?> CheckSecretAsync(string clientId, string secret, CancellationToken cancellationToken = default);

    /// <summary>
    /// A new secret, given once. The current one keeps working for <paramref name="overlap"/> (a day by default, at most 7;
    /// zero ends it at once, as when it leaked), and a previous one still in its overlap ends now. Tokens already given
    /// live out their minutes.
    /// </summary>
    Task<NewServiceClientSecret> NewSecretAsync(Guid clientId, TimeSpan? overlap = null, CancellationToken cancellationToken = default);

    /// <summary>Ends the previous secret now, for a holder that has switched over. Nothing happens when there's none.</summary>
    Task EndPreviousSecretAsync(Guid clientId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Holds the client until <paramref name="until"/> (in the future, at most a year away): a deliberate lock that keeps
    /// every address out and stops its live tokens at once, while someone looks into a runaway or suspect integration.
    /// Unlike deleting it, it's undone by <see cref="UnlockAsync"/>, and the holder needn't change anything. Locking again
    /// replaces the time. Works with the switch off.
    /// </summary>
    Task LockAsync(Guid clientId, DateTime until, CancellationToken cancellationToken = default);

    /// <summary>
    /// Unlocks the client: ends a deliberate lock (<see cref="LockAsync"/>), and lets back in each address that wrong
    /// secrets locked out of it, as when the real server tried a secret replaced with no overlap before it had the new one.
    /// Nothing happens, and nothing is audited, when neither is locked.
    /// </summary>
    Task UnlockAsync(Guid clientId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes the client: its tokens stop working at once, and its secrets and application go. The security log keeps its
    /// history, and its client ID is never given out again.
    /// </summary>
    Task DeleteAsync(Guid clientId, CancellationToken cancellationToken = default);
}

/// <summary>
/// A service client made, given a new secret, or deleted (<see cref="ServiceClientChanges"/>), so a host keeps its own
/// records in step: a site linked through a client follows the client's deletion, say.
/// </summary>
public sealed record ServiceClientChangedEto(Guid Id, Guid AccountId, string ClientId, string Name, string Change) : GuardEvent;

/// <summary>What <see cref="ServiceClientChangedEto"/> says happened.</summary>
public static class ServiceClientChanges
{
    public const string Created = "created";
    public const string NewSecret = "new-secret";
    public const string Deleted = "deleted";
}
