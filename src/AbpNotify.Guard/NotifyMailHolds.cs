using AbpGuard;

namespace AbpNotify.Guard;

/// <summary>Guard's legal holds (<see cref="IPersonalDataHolds"/>): one definition of "held" for the log and Guard's own sweeps.</summary>
public sealed class GuardMailHolds(IPersonalDataHolds holds) : INotifyMailHolds
{
    public async Task<(IReadOnlyList<Guid> Accounts, IReadOnlyList<string> Addresses)> HeldAsync(CancellationToken cancellationToken)
    {
        PersonalDataHeld held = await holds.HeldAsync(cancellationToken);
        return ([.. held.Accounts], [.. held.Addresses]);
    }
}
