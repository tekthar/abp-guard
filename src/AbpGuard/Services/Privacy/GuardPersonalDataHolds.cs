using Microsoft.EntityFrameworkCore;
using Volo.Abp.DependencyInjection;

namespace AbpGuard.Services.Privacy;

/// <summary>
/// The legal holds in force (Administration › Privacy): not released, and with no end or an end still to come. One
/// definition of "held" for every sweeper, Guard's own and the host's.
/// </summary>
[ExposeServices(typeof(IPersonalDataHolds), typeof(GuardPersonalDataHolds))]
public sealed class GuardPersonalDataHolds(GuardDb guardDb) : IPersonalDataHolds, ITransientDependency
{
    public Task<PersonalDataHeld> HeldAsync(CancellationToken cancellationToken = default) => guardDb.RunAsync(async db =>
    {
        DateTime now = DateTime.UtcNow;
        var holds = await db.LegalHolds.AsNoTracking().Where(h => h.ReleasedAt == null && (h.Until == null || h.Until > now))
            .Select(h => new { h.AccountId, h.Address }).ToListAsync(cancellationToken);
        if (holds.Count == 0)
        {
            return PersonalDataHeld.None;
        }

        return new PersonalDataHeld(
            holds.Where(h => h.AccountId is not null).Select(h => h.AccountId!.Value).ToHashSet(),
            holds.Where(h => !string.IsNullOrWhiteSpace(h.Address)).Select(h => h.Address!.Trim().ToLowerInvariant()).ToHashSet(StringComparer.Ordinal));
    }, cancellationToken: cancellationToken);
}
