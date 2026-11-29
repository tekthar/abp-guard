using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using AbpGuard.Domain;
using Volo.Abp;
using Volo.Abp.DependencyInjection;
using Volo.Abp.Domain.Entities;

namespace AbpGuard.Services;

/// <summary>A scope's members as the person asking sees them: the scope, what they may do, its grants and the roles in play.</summary>
public sealed record ScopeMembersView(
    string ScopeKey,
    ScopeMembershipInfo Info,
    ScopeMemberAccess Access,
    IReadOnlyList<GrantInfo> Members,
    IReadOnlyDictionary<Guid, JsonObject> Details,
    IReadOnlyDictionary<string, Role> Roles);

/// <summary>
/// A scope's members (0.10.0): its grants, read and changed through the host's <see cref="IScopeMembership"/>. Every
/// write checks the host's access and the roles the caller may give, asks the host to refuse first, then writes the grant
/// and calls the host's <see cref="IScopeMembership.AppliedAsync"/> in one transactional unit of work, so a throw there
/// undoes the grant. Site admins may always read, change and give every role offered.
/// </summary>
public class ScopeMembers(IEnumerable<IScopeMembership> hosts, RoleCatalog roles, AnonymousGrants anonymous, GuardDb guardDb) : ITransientDependency
{
    /// <summary>The scope's members, for one who may read them.</summary>
    public async Task<ScopeMembersView> ReadAsync(string scopeKey, bool siteAdmin, CancellationToken ct)
    {
        (IScopeMembership host, ScopeMembershipInfo info) = await FindAsync(scopeKey, ct);
        ScopeMemberAccess access = await AccessAsync(host, scopeKey, siteAdmin, ct);
        if (!access.Read)
        {
            throw Forbidden("You can't see the members here.");
        }

        List<GrantInfo> members = await roles.ListGrantsAsync(scopeKey, ct);
        IReadOnlyDictionary<Guid, JsonObject> details = members.Count == 0 ? new Dictionary<Guid, JsonObject>() : await host.DetailsAsync(scopeKey, members, ct);
        List<string> keys = [.. info.Roles.Select(r => r.Key), .. members.Select(m => m.RoleKey)];
        Dictionary<string, Role> found = await guardDb.RunAsync(db => db.Roles.AsNoTracking().Where(r => keys.Contains(r.Key)).ToDictionaryAsync(r => r.Key, ct),
            cancellationToken: ct);
        return new ScopeMembersView(scopeKey, info, access, members, details, found);
    }

    /// <summary>Gives a role to an account, a group or anonymous visitors (whose id is AbpGuard's own, whatever is sent).</summary>
    public async Task<GrantInfo> AddAsync(string scopeKey, string roleKey, PrincipalType type, Guid? principalId, DateTime? validUntil, JsonObject? details,
        Guid actor, bool siteAdmin, CancellationToken ct)
    {
        (IScopeMembership host, ScopeMembershipInfo info) = await FindAsync(scopeKey, ct);
        ScopeMemberAccess access = await EditAsync(host, scopeKey, siteAdmin, ct);
        Guid id = type == PrincipalType.Anonymous ? GuardConstants.AnonymousId : principalId ?? throw new UserFriendlyException("Say who to give the role to.");
        Offered(info, roleKey, type);
        EnsureGives(access, roleKey);
        Role role = await RoleAsync(roleKey, ct);
        ScopeMemberPrincipal principal = await PrincipalAsync(type, id, ct);

        GrantInfo? held = (await roles.ListGrantsAsync(scopeKey, ct)).FirstOrDefault(g => g.RoleId == role.Id && g.PrincipalType == type && g.PrincipalId == id);
        if (held is not null)
        {
            // A repeat: the member as they are, or a change of their details on the same grant.
            if (details is null)
            {
                return held;
            }

            ScopeMemberChange same = new(ScopeMemberChangeKind.Change, principal, roleKey, roleKey, held, null, details);
            await RefuseAsync(host, scopeKey, same, ct);
            await InOneAsync(() => host.AppliedAsync(scopeKey, same with { After = held }, ct), ct);
            return held;
        }

        ScopeMemberChange change = new(ScopeMemberChangeKind.Add, principal, null, roleKey, null, null, details);
        await RefuseAsync(host, scopeKey, change, ct);
        return await InOneAsync(async () =>
        {
            Guid grantId = type == PrincipalType.Anonymous
                ? await anonymous.GiveAsync(role.Id, scopeKey, actor, validUntil, ct)
                : await roles.GrantAsync(role.Id, type, id, info.Scope, scopeKey, validUntil, actor, ct);
            GrantInfo after = await GrantAsync(scopeKey, grantId, ct);
            await host.AppliedAsync(scopeKey, change with { After = after }, ct);
            return after;
        }, ct);
    }

    /// <summary>
    /// Changes a member's role, its end, or their details. A new role or end is a new grant (the old one taken back in the
    /// same step); details alone keep the grant. The end stays as it was unless one is given.
    /// </summary>
    public async Task<GrantInfo> ChangeAsync(string scopeKey, Guid grantId, string roleKey, DateTime? validUntil, JsonObject? details,
        Guid actor, bool siteAdmin, CancellationToken ct)
    {
        (IScopeMembership host, ScopeMembershipInfo info) = await FindAsync(scopeKey, ct);
        ScopeMemberAccess access = await EditAsync(host, scopeKey, siteAdmin, ct);
        GrantInfo before = await GrantAsync(scopeKey, grantId, ct);
        EnsureGives(access, before.RoleKey);
        bool sameRole = string.Equals(roleKey, before.RoleKey, StringComparison.Ordinal);
        if (!sameRole)
        {
            Offered(info, roleKey, before.PrincipalType);
            EnsureGives(access, roleKey);
        }

        Role role = await RoleAsync(roleKey, ct);
        DateTime? until = validUntil ?? before.ValidUntil;
        if (sameRole && details is null && until == before.ValidUntil)
        {
            // Nothing to change: nothing is written, and the host isn't asked.
            return before;
        }

        ScopeMemberPrincipal principal = await PrincipalAsync(before.PrincipalType, before.PrincipalId, ct);
        ScopeMemberChange change = new(ScopeMemberChangeKind.Change, principal, before.RoleKey, roleKey, before, null, details);
        await RefuseAsync(host, scopeKey, change, ct);
        return await InOneAsync(async () =>
        {
            GrantInfo after = before;
            if (!sameRole || until != before.ValidUntil)
            {
                await roles.RevokeAsync(before.Id, scopeKey, ct);
                Guid id = before.PrincipalType == PrincipalType.Anonymous
                    ? await anonymous.GiveAsync(role.Id, scopeKey, actor, until, ct)
                    : await roles.GrantAsync(role.Id, before.PrincipalType, before.PrincipalId, info.Scope, scopeKey, until, actor, ct);
                after = await GrantAsync(scopeKey, id, ct);
            }

            await host.AppliedAsync(scopeKey, change with { After = after }, ct);
            return after;
        }, ct);
    }

    /// <summary>Takes a member's role back.</summary>
    public async Task RemoveAsync(string scopeKey, Guid grantId, bool siteAdmin, CancellationToken ct)
    {
        (IScopeMembership host, _) = await FindAsync(scopeKey, ct);
        ScopeMemberAccess access = await EditAsync(host, scopeKey, siteAdmin, ct);
        GrantInfo before = await GrantAsync(scopeKey, grantId, ct);
        EnsureGives(access, before.RoleKey);
        ScopeMemberPrincipal principal = await PrincipalAsync(before.PrincipalType, before.PrincipalId, ct);
        ScopeMemberChange change = new(ScopeMemberChangeKind.Remove, principal, before.RoleKey, null, before, null, null);
        await RefuseAsync(host, scopeKey, change, ct);
        await InOneAsync(async () =>
        {
            await roles.RevokeAsync(before.Id, scopeKey, ct);
            await host.AppliedAsync(scopeKey, change, ct);
        }, ct);
    }

    /// <summary>Whether the caller may give a role: a site admin any the scope offers, anyone else those the host's access lists.</summary>
    public static bool MayGive(ScopeMemberAccess access, string roleKey) => access.Edit && (access.Gives is null || access.Gives.Contains(roleKey));

    private async Task<(IScopeMembership Host, ScopeMembershipInfo Info)> FindAsync(string scopeKey, CancellationToken ct)
    {
        foreach (IScopeMembership host in hosts)
        {
            if (await host.FindAsync(scopeKey, ct) is { } info)
            {
                return (host, info);
            }
        }

        throw new EntityNotFoundException($"No members are kept for \"{scopeKey}\" here.");
    }

    private static async Task<ScopeMemberAccess> AccessAsync(IScopeMembership host, string scopeKey, bool siteAdmin, CancellationToken ct) =>
        siteAdmin ? new ScopeMemberAccess(true, true) : await host.AccessAsync(scopeKey, ct);

    private static async Task<ScopeMemberAccess> EditAsync(IScopeMembership host, string scopeKey, bool siteAdmin, CancellationToken ct)
    {
        ScopeMemberAccess access = await AccessAsync(host, scopeKey, siteAdmin, ct);
        return access.Edit ? access : throw Forbidden("You can't change the members here.");
    }

    private static void EnsureGives(ScopeMemberAccess access, string roleKey)
    {
        if (!MayGive(access, roleKey))
        {
            throw Forbidden($"You can't give or take back the role \"{roleKey}\" here.");
        }
    }

    /// <summary>The scope offers the role to this kind of principal (400 when not).</summary>
    private static void Offered(ScopeMembershipInfo info, string roleKey, PrincipalType type)
    {
        ScopeRoleOption option = info.Roles.FirstOrDefault(r => string.Equals(r.Key, roleKey, StringComparison.Ordinal))
            ?? throw new UserFriendlyException($"\"{roleKey}\" isn't a role {info.Label} offers.");
        if (!option.Subjects.Contains(type))
        {
            throw new UserFriendlyException(type switch
            {
                PrincipalType.Anonymous => $"Anonymous visitors can't be given \"{roleKey}\" in {info.Label}.",
                PrincipalType.Group => $"A group can't be given \"{roleKey}\" in {info.Label}.",
                _ => $"An account can't be given \"{roleKey}\" in {info.Label}.",
            });
        }
    }

    private static async Task RefuseAsync(IScopeMembership host, string scopeKey, ScopeMemberChange change, CancellationToken ct)
    {
        if (await host.RefuseAsync(scopeKey, change, ct) is { Length: > 0 } reason)
        {
            throw new UserFriendlyException(reason, GuardErrorCodes.MemberRefused);
        }
    }

    private async Task<Role> RoleAsync(string roleKey, CancellationToken ct) =>
        await guardDb.RunAsync(db => db.Roles.AsNoTracking().FirstOrDefaultAsync(r => r.Key == roleKey, ct), cancellationToken: ct)
        ?? throw new UserFriendlyException($"There's no role \"{roleKey}\".");

    private async Task<GrantInfo> GrantAsync(string scopeKey, Guid grantId, CancellationToken ct) =>
        (await roles.ListGrantsAsync(scopeKey, ct)).FirstOrDefault(g => g.Id == grantId)
        ?? throw new EntityNotFoundException(typeof(RoleGrant), grantId);

    /// <summary>Who a change is about, as AbpGuard knows them; a principal that doesn't exist is refused (400).</summary>
    private Task<ScopeMemberPrincipal> PrincipalAsync(PrincipalType type, Guid id, CancellationToken ct) =>
        guardDb.RunAsync(async db =>
        {
            switch (type)
            {
                case PrincipalType.Account:
                    var account = await db.Accounts.AsNoTracking().Where(a => a.Id == id)
                        .Select(a => new { a.DisplayName, a.IsAgent, a.IsService }).FirstOrDefaultAsync(ct);
                    return account is null
                        ? throw new UserFriendlyException("There's no such account.")
                        : new ScopeMemberPrincipal(type, id, account.DisplayName, account.IsAgent, account.IsService);
                case PrincipalType.Group:
                    string? name = await db.Groups.AsNoTracking().Where(g => g.Id == id).Select(g => g.Name).FirstOrDefaultAsync(ct);
                    return name is null ? throw new UserFriendlyException("There's no such group.") : new ScopeMemberPrincipal(type, id, name);
                default:
                    return new ScopeMemberPrincipal(PrincipalType.Anonymous, GuardConstants.AnonymousId, RoleCatalog.AnonymousName);
            }
        }, cancellationToken: ct);

    /// <summary>
    /// One transactional unit of work for a write: the grant (whose own <see cref="GuardDb.RunAsync{T}"/> joins it) and the
    /// host's <see cref="IScopeMembership.AppliedAsync"/>, committed together or not at all.
    /// </summary>
    private Task<T> InOneAsync<T>(Func<Task<T>> work, CancellationToken ct) => guardDb.RunAsync(_ => work(), requiresNew: true, ct, isTransactional: true);

    private Task InOneAsync(Func<Task> work, CancellationToken ct) => guardDb.RunAsync(async _ => { await work(); return true; }, requiresNew: true, ct, isTransactional: true);

    private static UserFriendlyException Forbidden(string message) => new(message, GuardErrorCodes.Forbidden);
}
