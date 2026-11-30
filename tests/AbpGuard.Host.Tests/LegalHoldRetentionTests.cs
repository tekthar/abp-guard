using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using AbpGuard.Domain;
using AbpGuard.Services;
using AbpGuard.Services.Privacy;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>
/// A legal hold keeps what's someone's past its period (0.11.0): the security log's prune and Guard's sweeps leave a held
/// account's events and consent addresses, and a held address's, until the hold is released.
/// </summary>
public sealed partial class GuardAloneTests
{
    [Fact]
    public async Task What_a_legal_hold_holds_outlives_its_period_until_it_is_released()
    {
        using IServiceScope scope = _factory!.Services.CreateScope();
        IServiceProvider services = scope.ServiceProvider;
        IServiceAccounts accounts = services.GetRequiredService<IServiceAccounts>();
        AccountInfo held = await accounts.CreateAsync(new ServiceAccountInput("hold-kept"));
        AccountInfo free = await accounts.CreateAsync(new ServiceAccountInput("hold-free"));
        const string HeldAddress = "Held.Outsider@Example.test", FreeAddress = "free.outsider@example.test";
        GuardDb guardDb = services.GetRequiredService<GuardDb>();
        Guid holdId = Guid.NewGuid(), addressHoldId = Guid.NewGuid();

        // Old enough for both periods: the security log's (730 days by default) and the consent addresses' (365).
        List<Guid> events = [];
        await guardDb.RunAsync(async db =>
        {
            foreach ((Guid? account, Guid? acting, Guid? target) in new (Guid?, Guid?, Guid?)[]
                     { (held.Id, null, null), (null, held.Id, null), (null, null, held.Id), (free.Id, null, null) })
            {
                SecurityEvent e = new(Guid.NewGuid(), "test.hold", null, account, null, null)
                {
                    ActingAccountId = acting,
                    TargetType = target is null ? null : "Account",
                    TargetId = target,
                };
                db.SecurityEvents.Add(e);
                events.Add(e.Id);
            }

            db.PrivacyAcceptances.Add(new PrivacyAcceptance(Guid.NewGuid(), held.Id, null, 1, "test", "198.51.100.1"));
            db.PrivacyAcceptances.Add(new PrivacyAcceptance(Guid.NewGuid(), free.Id, null, 1, "test", "198.51.100.2"));
            db.PrivacyAcceptances.Add(new PrivacyAcceptance(Guid.NewGuid(), null, HeldAddress.ToLowerInvariant(), 1, "test", "198.51.100.3"));
            db.PrivacyAcceptances.Add(new PrivacyAcceptance(Guid.NewGuid(), null, FreeAddress, 1, "test", "198.51.100.4"));
            db.LegalHolds.Add(new LegalHold(holdId, held.Id, null, "A court asked", null, held.Id));
            db.LegalHolds.Add(new LegalHold(addressHoldId, null, HeldAddress.ToLowerInvariant(), "A regulator asked", DateTime.UtcNow.AddDays(30), held.Id));
            await db.SaveChangesAsync();
        }, requiresNew: true);
        string ids = string.Join(",", events.Select(e => $"'{e}'"));
        await SqlAsync($"UPDATE guard.security_events SET \"Time\" = now() - interval '800 days' WHERE \"Id\" IN ({ids})");
        await SqlAsync("UPDATE guard.privacy_acceptances SET \"At\" = now() - interval '400 days' WHERE \"Where\" = 'test'");

        PersonalDataHeld now = await services.GetRequiredService<IPersonalDataHolds>().HeldAsync();
        Assert.True(now.HoldsAccount(held.Id) && !now.HoldsAccount(free.Id) && now.HoldsAddress(HeldAddress) && !now.HoldsAddress(FreeAddress));

        SecurityAuditRetention audit = new(services.GetRequiredService<IServiceScopeFactory>(), NullLogger<SecurityAuditRetention>.Instance);
        GuardRetention retention = services.GetServices<IPersonalDataSweeper>().OfType<GuardRetention>().Single();
        await audit.PruneAsync(CancellationToken.None);
        await retention.SweepAsync(GuardRetention.ConsentAddresses, DateTime.UtcNow.AddDays(-365), 1000);

        // Held: done by them, as them and to them stays; the other goes. Their addresses stay; the others' are forgotten.
        Assert.Equal("3", await SqlAsync($"SELECT count(*) FROM guard.security_events WHERE \"Id\" IN ({ids})"));
        Assert.Equal("0", await SqlAsync($"SELECT count(*) FROM guard.security_events WHERE \"AccountId\" = '{free.Id}' AND \"Type\" = 'test.hold'"));
        Assert.Equal("198.51.100.1,198.51.100.3", await SqlAsync(
            "SELECT string_agg(\"Ip\", ',' ORDER BY \"Ip\") FROM guard.privacy_acceptances WHERE \"Where\" = 'test' AND \"Ip\" IS NOT NULL"));

        // Released, and past its end: nothing is held any more, and the next sweep takes what's left.
        await SqlAsync($"UPDATE guard.legal_holds SET \"ReleasedAt\" = now() WHERE \"Id\" = '{holdId}'");
        await SqlAsync($"UPDATE guard.legal_holds SET \"Until\" = now() - interval '1 minute' WHERE \"Id\" = '{addressHoldId}'");
        PersonalDataHeld after = await services.GetRequiredService<IPersonalDataHolds>().HeldAsync();
        Assert.False(after.HoldsAccount(held.Id) || after.HoldsAddress(HeldAddress));
        await audit.PruneAsync(CancellationToken.None);
        await retention.SweepAsync(GuardRetention.ConsentAddresses, DateTime.UtcNow.AddDays(-365), 1000);
        Assert.Equal("0", await SqlAsync($"SELECT count(*) FROM guard.security_events WHERE \"Id\" IN ({ids})"));
        Assert.Equal("0", await SqlAsync("SELECT count(*) FROM guard.privacy_acceptances WHERE \"Where\" = 'test' AND \"Ip\" IS NOT NULL"));
    }
}
