namespace AbpGuard;

/// <summary>
/// Hits counted per key over a sliding window for the whole site: what Guard's limits count with (signing in,
/// self-service, second-factor codes), so every server counts the same and a lockout on one is a lockout on all. A
/// host may give its own. A window is at most a day. In AbpGuard.Contracts (0.15.0), so a host's own code counts
/// with the site's limits without the whole package; AbpGuard forwards it for code built against 0.14.0 and before.
/// </summary>
public interface IGuardRateLimits
{
    /// <summary>
    /// Counts a hit for the key unless it already has <paramref name="max"/> within the window; whether it was counted.
    /// To have several limits all count an attempt, take from each before combining them.
    /// </summary>
    Task<bool> TryTakeAsync(string key, int max, TimeSpan window, CancellationToken cancellationToken = default);

    /// <summary>Counts a hit for the key, however many it has.</summary>
    Task AddAsync(string key, CancellationToken cancellationToken = default);

    /// <summary>The key's hits within the window, without counting another.</summary>
    Task<int> CountAsync(string key, TimeSpan window, CancellationToken cancellationToken = default);

    /// <summary>Forgets the key's hits.</summary>
    Task ResetAsync(string key, CancellationToken cancellationToken = default);
}
