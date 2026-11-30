using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using AbpGuard.Acting;
using AbpGuard.Data;
using AbpGuard.Domain;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using OpenIddict.Server.AspNetCore;
using Volo.Abp.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AbpGuard.Services;

/// <summary>
/// A service client at the token endpoint (docs/service-clients.md, "The grant"). Two halves, one request:
/// <list type="bullet">
/// <item>the secret check, from the application manager's (<see cref="ServiceClientApplicationManager"/>): the feature
/// on, a row for the application, not locked (by an admin, or for this address), the current secret or the previous one
/// within its overlap; a wrong secret counts against the address it came from;</item>
/// <item>the token, from the token endpoint once OpenIddict has authenticated the client: an active service account,
/// the rate limit, the claims, what goes in the security log and what only stamps the row.</item>
/// </list>
/// Scoped, so the second half knows which secret the first matched. What counts is shared by every server (the site's
/// rate limits, conditional updates of the row), never read-modify-write: several servers share a client.
/// </summary>
public class ServiceClientGrant(GuardDb guardDb, OidcDbContext oidc, SecurityLog audit, IGuardRateLimits limits, LoginRateLimiter signIns,
    Microsoft.AspNetCore.Http.IHttpContextAccessor http, IOptions<GuardOptions> options, IOptions<GuardNames> names) : IScopedDependency
{
    /// <summary>What a service client's token says of how it was had: by a client's secret, never a person.</summary>
    public const string ClientMethod = "client";

    /// <summary>What OpenIddict answers a wrong client secret (its ID2055), given for an unknown client ID too.</summary>
    public const string WrongCredentials = "The specified client credentials are invalid.";

    public const string WrongCredentialsUri = "https://documentation.openiddict.com/errors/ID2055";

    /// <summary>How often a routine token stamps the client's row.</summary>
    private static readonly TimeSpan StampEvery = TimeSpan.FromMinutes(1);

    private (Guid Id, SecretMatch Match)? _matched;

    /// <summary>Whether service clients are on: the switch, read on each request (the grant itself is listed only from startup).</summary>
    public bool On => options.Value.Features.ServiceClients;

    /// <summary>
    /// Checks a secret given for a service client's application. False for a client switched off, deleted (an
    /// application with no row), deliberately locked, an address locked out of it, or a wrong secret. Nothing in the
    /// answer tells which.
    /// </summary>
    public async Task<bool> CheckSecretAsync(string applicationId, string secret, CancellationToken cancellationToken = default)
    {
        if (!On || !Guid.TryParse(applicationId, out Guid application))
        {
            return false;
        }

        DateTime now = DateTime.UtcNow;
        string? ip = http.HttpContext?.Connection.RemoteIpAddress?.ToString();
        ServiceClient? client = await guardDb.RunAsync(db => db.ServiceClients.AsNoTracking().FirstOrDefaultAsync(c => c.ApplicationId == application, cancellationToken),
            cancellationToken: cancellationToken);
        if (client is null || client.IsLocked(now))
        {
            return false;
        }

        GuardServiceClientLockout lockout = options.Value.ServiceClients.Lockout;
        if (await limits.CountAsync(LockKey(client.Id, ip), TimeSpan.FromMinutes(lockout.Minutes), cancellationToken) > 0)
        {
            return false;
        }

        SecretMatch match = client.Match(PersonalTokens.Hash(secret), now);
        if (match == SecretMatch.None)
        {
            await CountFailureAsync(client, ip, now, cancellationToken);
            return false;
        }

        await limits.ResetAsync(FailKey(client.Id, ip), cancellationToken);
        _matched = (client.Id, match);
        return true;
    }

    /// <summary>
    /// A host's check of a client's own secret, by its client ID (<see cref="IServiceClients.CheckSecretAsync"/>): what
    /// the token endpoint checks, both halves. An address blocked for failures is refused before any lookup, an ID that
    /// isn't a client's counts against it, then <see cref="CheckSecretAsync"/>, then the account that holds it. The
    /// client's row and whether the previous secret matched, or null.
    /// </summary>
    internal async Task<(Guid Client, bool Previous)?> CheckClientSecretAsync(string clientId, string secret, CancellationToken cancellationToken)
    {
        string? ip = http.HttpContext?.Connection.RemoteIpAddress?.ToString();
        if (!On || await signIns.IpBlockedAsync(ip, cancellationToken))
        {
            return null;
        }

        var found = await guardDb.RunAsync(db => db.ServiceClients.AsNoTracking().Where(c => c.ClientId == clientId)
            .Join(db.Accounts.AsNoTracking(), c => c.AccountId, a => a.Id, (c, a) => new { c.ApplicationId, Account = a })
            .FirstOrDefaultAsync(cancellationToken), cancellationToken: cancellationToken);
        if (found is null)
        {
            await signIns.RecordFailureAsync(ip, cancellationToken);
            return null;
        }

        return await CheckSecretAsync(found.ApplicationId.ToString(), secret, cancellationToken) && Holds(found.Account) && _matched is { } matched
            ? (matched.Id, matched.Match == SecretMatch.Previous)
            : null;
    }

    /// <summary>
    /// A wrong secret. The client ID isn't secret, so a client-wide lock would let anyone keep the real server out:
    /// it counts against the address it came from instead, in the sign-in limits (whose block, checked before any lookup,
    /// stops a guesser) and toward that address's lock on this client. Only the server that takes the lock audits it.
    /// </summary>
    private async Task CountFailureAsync(ServiceClient client, string? ip, DateTime now, CancellationToken cancellationToken)
    {
        await signIns.RecordFailureAsync(ip, cancellationToken);
        GuardServiceClientLockout lockout = options.Value.ServiceClients.Lockout;
        await limits.AddAsync(FailKey(client.Id, ip), cancellationToken);
        if (await limits.CountAsync(FailKey(client.Id, ip), TimeSpan.FromMinutes(lockout.WindowMinutes), cancellationToken) >= lockout.Attempts
            && await limits.TryTakeAsync(LockKey(client.Id, ip), 1, TimeSpan.FromMinutes(lockout.Minutes), cancellationToken))
        {
            await limits.ResetAsync(FailKey(client.Id, ip), cancellationToken);
            await AuditAsync(client, SecurityAuditTypes.ServiceClientLocked, cancellationToken, ("from", ip), ("lockedUntil", now.AddMinutes(lockout.Minutes)));
        }
    }

    /// <summary>The rate-limit key that counts an address's wrong secrets for a client (also cleared by an admin's unlock).</summary>
    internal static string FailKey(Guid client, string? ip) => $"service-client-fail|{client}|{ip}";

    /// <summary>The rate-limit key of an address's lock on a client, taken after too many wrong secrets.</summary>
    internal static string LockKey(Guid client, string? ip) => $"service-client-lock|{client}|{ip}";

    /// <summary>
    /// The token for a client OpenIddict has authenticated (its secret checked above): its principal, or why not. The
    /// secret is proven by now, so the reason may say what's wrong.
    /// </summary>
    public async Task<(ClaimsPrincipal? Principal, string? Refused)> IssueAsync(string clientId, string? ip, CancellationToken cancellationToken = default)
    {
        const string NotAllowed = "This client can't have a token.";
        if (!On)
        {
            return (null, NotAllowed);
        }

        DateTime now = DateTime.UtcNow;
        (ServiceClient? client, Account? account) = await guardDb.RunAsync(async db =>
        {
            ServiceClient? client = await db.ServiceClients.AsNoTracking().FirstOrDefaultAsync(c => c.ClientId == clientId, cancellationToken);
            Account? account = client is null ? null : await db.Accounts.AsNoTracking().FirstOrDefaultAsync(a => a.Id == client.AccountId, cancellationToken);
            return (client, account);
        }, cancellationToken: cancellationToken);
        if (client is null || account is null || _matched?.Id != client.Id || client.IsLocked(now))
        {
            return (null, NotAllowed);
        }

        if (!Holds(account))
        {
            return (null, "The client's account isn't active.");
        }

        // Counted from the client's own token rows: exact across servers and restarts.
        GuardServiceClientOptions settings = options.Value.ServiceClients;
        DateTime hourAgo = now.AddHours(-1);
        int lastHour = await oidc.Set<OpenIddictEntityFrameworkCoreToken<Guid>>()
            .CountAsync(t => t.Application!.Id == client.ApplicationId && t.CreationDate > hourAgo, cancellationToken);
        if (lastHour >= settings.TokensPerHour)
        {
            // The first refusal in an hour is audited, not each.
            if (await limits.TryTakeAsync($"service-client-limit|{client.Id}", 1, TimeSpan.FromHours(1), cancellationToken))
            {
                await AuditAsync(client, SecurityAuditTypes.ServiceClientRateLimited, cancellationToken, ("perHour", settings.TokensPerHour));
            }

            return (null, $"This client has had {settings.TokensPerHour} tokens in the last hour, as many as it may: keep each token until shortly before it expires.");
        }

        await NoteUseAsync(client, ip, now, cancellationToken);
        return (Principal(client, account, settings), null);
    }

    /// <summary>
    /// What a token says of its use: the first after a new secret and any taken with the previous one are audited, and the
    /// first from an address the client hasn't used; a routine one only stamps the row, at most once a minute.
    /// </summary>
    private async Task NoteUseAsync(ServiceClient client, string? ip, DateTime now, CancellationToken cancellationToken)
    {
        DateTime stampBefore = now - StampEvery;
        string? from = ip is { Length: > 0 } ? ip[..Math.Min(ip.Length, 64)] : null;
        int first = await guardDb.RunAsync(db => db.ServiceClients.Where(c => c.Id == client.Id && (c.LastUsedAt == null || c.LastUsedAt < c.SecretMadeAt))
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.LastUsedAt, now).SetProperty(c => c.LastUsedFrom, from), cancellationToken), requiresNew: true, cancellationToken);
        if (first > 0)
        {
            await AuditAsync(client, SecurityAuditTypes.ServiceClientFirstToken, cancellationToken, ("from", from),
                ("secret", _matched?.Match == SecretMatch.Previous ? "previous" : "current"));
        }
        else
        {
            await guardDb.RunAsync(db => db.ServiceClients.Where(c => c.Id == client.Id && c.LastUsedAt < stampBefore)
                .ExecuteUpdateAsync(s => s.SetProperty(c => c.LastUsedAt, now).SetProperty(c => c.LastUsedFrom, from), cancellationToken), requiresNew: true, cancellationToken);
        }

        if (_matched?.Match == SecretMatch.Previous)
        {
            await AuditAsync(client, SecurityAuditTypes.ServiceClientPreviousSecretUsed, cancellationToken, ("from", from), ("previousSecretEndsAt", client.PreviousSecretEndsAt));
        }

        if (from is not null && !client.RecentAddresses.Contains(from))
        {
            // Newest first, the last few kept. Only the update that adds it audits; a first token says where it came from already.
            // Built from the row as read: two new addresses at once may keep only one of them, which is fine for a hint.
            List<string> recent = [from, .. client.RecentAddresses.Take(ServiceClient.RecentAddressCount - 1)];
            int added = await guardDb.RunAsync(db => db.ServiceClients.Where(c => c.Id == client.Id && !c.RecentAddresses.Contains(from))
                .ExecuteUpdateAsync(s => s.SetProperty(c => c.RecentAddresses, recent), cancellationToken), requiresNew: true, cancellationToken);
            if (added > 0 && first == 0)
            {
                await AuditAsync(client, SecurityAuditTypes.ServiceClientNewAddress, cancellationToken, ("from", from));
            }
        }
    }

    /// <summary>
    /// The token's claims: the service account as subject, the client, and its limits in the claims the acting context
    /// reads (the token claim is the client row's id, a Guid, so they apply). No auth_time: it never passes a step-up.
    /// </summary>
    private ClaimsPrincipal Principal(ServiceClient client, Account account, GuardServiceClientOptions settings)
    {
        GuardNames claims = names.Value;
        ClaimsIdentity identity = new(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme, Claims.Name, Claims.Role);
        identity.SetClaim(Claims.Subject, account.Id.ToString())
            .SetClaim(Claims.Name, account.Username)
            .SetClaim("display_name", account.DisplayName)
            .SetClaim(Claims.ClientId, client.ClientId)
            .SetClaim(claims.TokenClaim, client.Id.ToString())
            .SetClaim(claims.TokenAccessClaim, client.Access)
            .SetClaims(Claims.AuthenticationMethodReference, [ClientMethod]);
        foreach (Guid resource in client.ResourceIds ?? [])
        {
            identity.AddClaim(new Claim(claims.TokenProjectClaim, resource.ToString()));
        }

        foreach (string tool in client.Tools ?? [])
        {
            identity.AddClaim(new Claim(claims.TokenToolClaim, tool));
        }

        identity.SetScopes(options.Value.ApiScope);
        identity.SetAccessTokenLifetime(TimeSpan.FromMinutes(settings.TokenMinutes));
        identity.SetDestinations(_ => [Destinations.AccessToken]);
        return new ClaimsPrincipal(identity);
    }

    /// <summary>
    /// Why a client token presented to an API is refused now, or null: the feature off, the client deleted or locked, or
    /// its account not active. A backstop for a revocation missed: deleting a client or ending its account's sessions
    /// revokes its tokens too.
    /// </summary>
    public async Task<string?> RefusedTokenAsync(ClaimsPrincipal principal, CancellationToken cancellationToken = default)
    {
        if (!On)
        {
            return "Service clients are switched off on this site.";
        }

        if (!Guid.TryParse(principal.GetClaim(names.Value.TokenClaim), out Guid id))
        {
            return "The token names no client.";
        }

        DateTime now = DateTime.UtcNow;
        var found = await guardDb.RunAsync(db => db.ServiceClients.AsNoTracking().Where(c => c.Id == id)
            .Join(db.Accounts.AsNoTracking(), c => c.AccountId, a => a.Id, (c, a) => new { c.LockedUntil, Account = a })
            .FirstOrDefaultAsync(cancellationToken), cancellationToken: cancellationToken);
        return found is null ? "The client was deleted."
            : found.LockedUntil > now ? "The client is locked."
            : !Holds(found.Account) || principal.GetClaim(Claims.Subject) != found.Account.Id.ToString() ? "The client's account isn't active."
            : null;
    }

    /// <summary>A service account that may hold a client's tokens now: active, not an agent's, not merged or erased.</summary>
    private static bool Holds(Account account) =>
        account.IsService && !account.IsAgent && account.Status == AccountStatus.Active && account.MergedIntoId is null && account.ErasedAt is null;

    /// <summary>Whether a token is a service client's: its <c>amr</c> says so.</summary>
    public static bool IsClientToken(ClaimsPrincipal? principal) => principal?.GetClaims(Claims.AuthenticationMethodReference).Contains(ClientMethod) == true;

    private async Task AuditAsync(ServiceClient client, string type, CancellationToken cancellationToken, params (string Key, object? Value)[] more)
    {
        string? username = await guardDb.RunAsync(db => db.Accounts.AsNoTracking().Where(a => a.Id == client.AccountId).Select(a => a.Username).FirstOrDefaultAsync(cancellationToken),
            cancellationToken: cancellationToken);
        Dictionary<string, object?> detail = new() { ["client"] = client.Id, ["clientId"] = client.ClientId, ["name"] = client.Name };
        foreach ((string key, object? value) in more)
        {
            detail[key] = value;
        }

        await audit.WriteAsync(type, new AuditTarget("Account", client.AccountId, username), detail, cancellationToken);
    }
}
