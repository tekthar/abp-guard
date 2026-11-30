using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using AbpGuard.Data;
using AbpGuard.Domain;
using Volo.Abp.DependencyInjection;

namespace AbpGuard.Services.Privacy;

/// <summary>
/// Guard's retention rules: someone who signed up and never confirmed goes after a week, with their
/// account; apps' sign-ins and tokens go a month after they ended (expired or revoked), through OpenIddict's own pruning;
/// the network address a notice was accepted from goes after a year, the acceptance (who, which version, where, when) stays.
/// The security log has its own period (Administration › Security), and browsers' sessions go a month after they end.
/// </summary>
[ExposeServices(typeof(IPersonalDataSweeper))]
public sealed class GuardRetention(GuardDb guardDb, AccountProjector projector, IOpenIddictTokenManager tokens, IOpenIddictAuthorizationManager authorizations,
    OidcDbContext oidc, IOpenIddictApplicationManager applications, IOptions<GuardOptions> options, IOptions<GuardNames> names, IPersonalDataHolds holds)
    : IPersonalDataSweeper, ITransientDependency
{
    public const string UnconfirmedSignUps = "guard.unconfirmed-sign-ups";
    public const string AppSignIns = "guard.app-sign-ins";
    public const string ConsentAddresses = "guard.consent-ips";

    public IReadOnlyList<RetentionRule> Rules { get; } =
    [
        new(UnconfirmedSignUps, "guard.accounts", new("Sign-ups never confirmed", "تسجيلات لم تُؤكَّد"), 7, 1, 90),
        new(AppSignIns, "guard.sessions", new("Apps' sign-ins after they end", "عمليات دخول التطبيقات بعد انتهائها"), 30, 1, 365),
        new(ConsentAddresses, "guard.consent", new("Where a notice was accepted from (the network address)", "العنوان الشبكي الذي قُبل منه الإشعار"), 365, 30, 1825),
    ];

    public Task<int> SweepAsync(string rule, DateTime before, int batch, CancellationToken cancellationToken = default) => rule switch
    {
        UnconfirmedSignUps => SignUpsAsync(before, batch, cancellationToken),
        AppSignIns => AppSignInsAsync(before, cancellationToken),
        ConsentAddresses => ConsentAddressesAsync(before, batch, cancellationToken),
        _ => Task.FromResult(0),
    };

    /// <summary>Where a notice was accepted from, past its period: forgotten, but for someone under a legal hold.</summary>
    private async Task<int> ConsentAddressesAsync(DateTime before, int batch, CancellationToken ct)
    {
        PersonalDataHeld held = await holds.HeldAsync(ct);
        List<Guid> heldAccounts = [.. held.Accounts];
        List<string> heldAddresses = [.. held.Addresses];
        return await guardDb.RunAsync(db => db.PrivacyAcceptances
            .Where(a => a.Ip != null && a.At < before)
            .Where(a => !(a.AccountId != null && heldAccounts.Contains(a.AccountId.Value)) && !(a.Address != null && heldAddresses.Contains(a.Address.ToLower())))
            .OrderBy(a => a.At).Take(batch)
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.Ip, (string?)null), ct), requiresNew: true, ct);
    }

    /// <summary>
    /// A sign-up's record still waiting for its link, and the account it made. Only an account no other record holds goes
    /// (never signed in, inactive, not a service account): a placeholder from an import with the same username keeps its
    /// account, which a rebuild gives back to its own record. No host heard of a pending account (sign-up keeps the
    /// rebuild's events to itself until the address is confirmed), so none is told it went.
    /// </summary>
    private async Task<int> SignUpsAsync(DateTime before, int batch, CancellationToken ct)
    {
        PersonalDataHeld held = await holds.HeldAsync(ct);
        return await SignUpsAsync(before, batch, [.. held.Addresses], [.. held.Accounts], ct);
    }

    /// <summary>The sign-ups past their period, but for an address or an account under a legal hold.</summary>
    private Task<int> SignUpsAsync(DateTime before, int batch, List<string> heldAddresses, List<Guid> heldAccounts, CancellationToken ct) => guardDb.RunAsync(async db =>
    {
        List<DirectoryUser> pending = await db.DirectoryUsers.Where(u => u.PendingSince != null && u.PendingSince < before)
            .Where(u => !(u.Email != null && heldAddresses.Contains(u.Email.ToLower())))
            .Where(u => !db.Accounts.Any(a => a.DirectoryUserId == u.Id && heldAccounts.Contains(a.Id)))
            .OrderBy(u => u.PendingSince).Take(batch).ToListAsync(ct);
        List<Guid> records = [.. pending.Select(u => u.Id)];
        List<string> usernames = [.. pending.Select(u => u.NormalizedUsername).Distinct()];
        HashSet<string> heldElsewhere = [.. await db.DirectoryUsers.Where(u => usernames.Contains(u.NormalizedUsername) && !records.Contains(u.Id))
            .Select(u => u.NormalizedUsername).Distinct().ToListAsync(ct)];
        List<Guid> accounts = [.. (await db.Accounts.Where(a => a.DirectoryUserId != null && records.Contains(a.DirectoryUserId.Value)
                && a.Status != AccountStatus.Active && !a.IsService && a.LastLoginAt == null && a.MergedIntoId == null)
            .Select(a => new { a.Id, a.NormalizedUsername }).ToListAsync(ct)).Where(a => !heldElsewhere.Contains(a.NormalizedUsername)).Select(a => a.Id)];
        await db.Memberships.Where(m => (m.MemberType == MemberType.Account && accounts.Contains(m.MemberId))
            || (m.MemberType == MemberType.DirectoryUser && records.Contains(m.MemberId))).ExecuteDeleteAsync(ct);
        await db.RoleGrants.Where(g => g.PrincipalType == PrincipalType.Account && accounts.Contains(g.PrincipalId)).ExecuteDeleteAsync(ct);
        await db.AccountEmails.Where(e => accounts.Contains(e.AccountId)).ExecuteDeleteAsync(ct);
        await db.PersonalAccessTokens.Where(t => accounts.Contains(t.AccountId)).ExecuteDeleteAsync(ct);
        await db.SecondFactors.Where(f => accounts.Contains(f.AccountId)).ExecuteDeleteAsync(ct);
        await db.Passkeys.Where(p => accounts.Contains(p.AccountId)).ExecuteDeleteAsync(ct);
        await db.PasskeyChallenges.Where(c => accounts.Contains(c.AccountId)).ExecuteDeleteAsync(ct);
        await db.RecoveryCodes.Where(c => accounts.Contains(c.AccountId)).ExecuteDeleteAsync(ct);
        await db.SentCodes.Where(c => accounts.Contains(c.AccountId)).ExecuteDeleteAsync(ct);
        await db.SignInTickets.Where(t => accounts.Contains(t.AccountId)).ExecuteDeleteAsync(ct);
        await db.WebSessions.Where(w => accounts.Contains(w.AccountId)).ExecuteDeleteAsync(ct);
        await db.Accounts.Where(a => accounts.Contains(a.Id)).ExecuteDeleteAsync(ct);
        db.DirectoryUsers.RemoveRange(pending);
        await db.SaveChangesAsync(ct);
        if (heldElsewhere.Count > 0)
        {
            await projector.RebuildAsync(db, [.. heldElsewhere], ct);
            await db.SaveChangesAsync(ct);
        }

        return pending.Count;
    }, requiresNew: true, ct, isTransactional: true);

    /// <summary>
    /// Tokens and permissions no longer good (expired, revoked, ended), made before the period: OpenIddict prunes them.
    /// Service clients' tokens go sooner, a day after they expire (Guard:ServiceClients:TokenRetention), or each client
    /// would leave thousands a month; and a service client's application left without its row goes once it's an hour old.
    /// </summary>
    private async Task<int> AppSignInsAsync(DateTime before, CancellationToken ct)
    {
        DateTimeOffset threshold = new(before, TimeSpan.Zero);
        long removed = await tokens.PruneAsync(threshold, ct) + await authorizations.PruneAsync(threshold, ct)
            + await ServiceClientTokensAsync(ct) + await OrphanedClientAppsAsync(ct);
        return (int)Math.Min(removed, PersonalDataRetention.Batch - 1); // pruned whole: one call
    }

    private async Task<int> ServiceClientTokensAsync(CancellationToken ct)
    {
        DateTime expiredBefore = DateTime.UtcNow - options.Value.ServiceClients.TokenRetention;
        List<Guid> clientApps = await guardDb.RunAsync(db => db.ServiceClients.AsNoTracking().Select(c => c.ApplicationId).ToListAsync(ct), cancellationToken: ct);
        return clientApps.Count == 0 ? 0 : await oidc.Set<OpenIddictEntityFrameworkCoreToken<Guid>>()
            .Where(t => clientApps.Contains(t.Application!.Id) && t.ExpirationDate < expiredBefore).ExecuteDeleteAsync(ct);
    }

    /// <summary>
    /// Applications marked as a service client's with no row: made just before a row that couldn't be saved, and not
    /// removed again. Left an hour first, so one whose row is being saved right now stays.
    /// </summary>
    private async Task<int> OrphanedClientAppsAsync(CancellationToken ct)
    {
        List<Guid> clientApps = await guardDb.RunAsync(db => db.ServiceClients.AsNoTracking().Select(c => c.ApplicationId).ToListAsync(ct), cancellationToken: ct);
        string kind = $"\"{OAuthAgents.ServiceClient}\"";
        var marked = await oidc.Set<OpenIddictEntityFrameworkCoreApplication<Guid>>().AsNoTracking()
            .Where(a => a.Properties != null && a.Properties.Contains(kind) && !clientApps.Contains(a.Id))
            .Select(a => new { a.Id, a.Properties }).ToListAsync(ct);
        DateTime hourAgo = DateTime.UtcNow.AddHours(-1);
        int removed = 0;
        foreach (var app in marked)
        {
            if (!OrphanOldEnough(app.Properties!, names.Value.AppKindProperty, hourAgo))
            {
                continue;
            }

            await ServiceClientManager.DeleteApplicationAsync(oidc, applications, app.Id, ct);
            removed++;
        }

        return removed;
    }

    /// <summary>Whether the properties are a service client's application's, made before the hour (or saying no time).</summary>
    private static bool OrphanOldEnough(string properties, string kindProperty, DateTime hourAgo)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(properties);
            return document.RootElement.TryGetProperty(kindProperty, out JsonElement kind) && kind.ValueKind == JsonValueKind.String
                && kind.GetString() == OAuthAgents.ServiceClient
                && (!document.RootElement.TryGetProperty(ServiceClientManager.MadeAtProperty, out JsonElement made)
                    || !made.TryGetDateTime(out DateTime at) || at.ToUniversalTime() < hourAgo);
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
