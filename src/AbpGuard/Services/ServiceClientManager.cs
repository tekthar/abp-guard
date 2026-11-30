using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using AbpGuard.Acting;
using AbpGuard.Controllers;
using AbpGuard.Domain;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using Volo.Abp;
using Volo.Abp.DependencyInjection;
using Volo.Abp.Domain.Entities;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AbpGuard.Services;

/// <summary>
/// Service clients (docs/service-clients.md), for the host (<see cref="IServiceClients"/>) and Guard's administration:
/// Guard's row with the secrets and limits, and an OpenIddict application row the token endpoint knows the client by.
/// The application is made first and goes first, so a client row never points at nothing for long; if the row can't be
/// saved, the application made for it is removed again.
/// </summary>
[ExposeServices(typeof(IServiceClients), typeof(ServiceClientManager))]
public class ServiceClientManager(GuardDb guardDb, SecurityLog audit, IGuardEventSink events, PersonalTokens tokens, ActingContext acting,
    IOpenIddictApplicationManager applications, IOptions<GuardOptions> options, IOptions<GuardNames> names, Data.OidcDbContext oidc,
    IGuardRateLimits limits, ServiceClientGrant grant)
    : IServiceClients, ITransientDependency
{
    private const string Base32 = "abcdefghijklmnopqrstuvwxyz234567";

    /// <summary>The application property that says when a service client's application was made.</summary>
    public const string MadeAtProperty = "made_at";

    /// <summary>How many characters of a secret after its prefix a list shows.</summary>
    private const int ShownCharacters = 8;

    public async Task<NewServiceClientSecret> CreateAsync(ServiceClientInput input, CancellationToken cancellationToken = default)
    {
        EnsureOn();
        string name = CheckName(input.Name);
        (List<Guid>? resources, List<string>? tools) = await tokens.CheckLimitsAsync(input.Access, input.ResourceIds, input.Tools, cancellationToken);
        Account account = await HolderAsync(input.AccountId, cancellationToken);
        await guardDb.RunAsync(db => EnsureRoomAsync(db, account, name, cancellationToken), cancellationToken: cancellationToken);

        string clientId = NewClientId();
        string secret = NewSecret();
        object app = await applications.CreateAsync(Descriptor(clientId, name), cancellationToken);
        Guid applicationId = Guid.Parse((await applications.GetIdAsync(app, cancellationToken))!);
        try
        {
            ServiceClient client = await guardDb.RunAsync(async db =>
            {
                // Again inside the write, so two at once can't both take the last place or the same name.
                await EnsureRoomAsync(db, account, name, cancellationToken);
                ServiceClient client = new(Guid.NewGuid(), account.Id, name, clientId, applicationId, PersonalTokens.Hash(secret), Shown(secret), input.Access,
                    resources, tools, acting.SubjectId ?? account.Id, DateTime.UtcNow);
                db.ServiceClients.Add(client);
                audit.Add(db, SecurityAuditTypes.ServiceClientCreated, Target(account),
                    new { client = client.Id, clientId, name, secret = client.SecretPrefix, access = client.Access, resources, tools });
                await db.SaveChangesAsync(cancellationToken);
                await GuardEvents.PublishAsync(events, Changed(client, ServiceClientChanges.Created), cancellationToken);
                return client;
            }, requiresNew: true, cancellationToken, isTransactional: true);
            return new NewServiceClientSecret(Info(client), secret);
        }
        catch (Exception e) when (NameIndexRefused(e))
        {
            // Two made with the same name at once both passed the check above; the index refused the second.
            await applications.DeleteAsync(app, CancellationToken.None);
            throw NameTaken(account, name);
        }
        catch
        {
            await applications.DeleteAsync(app, CancellationToken.None);
            throw;
        }
    }

    private const string NameIndex = "IX_service_clients_AccountId_lower_Name";

    private static bool NameIndexRefused(Exception e)
    {
        for (Exception? inner = e; inner is not null; inner = inner.InnerException)
        {
            if (inner is Npgsql.PostgresException { SqlState: Npgsql.PostgresErrorCodes.UniqueViolation, ConstraintName: NameIndex })
            {
                return true;
            }
        }

        return false;
    }

    private static UserFriendlyException NameTaken(Account account, string name) =>
        new($"{account.Username} already has a client called {name}.", GuardErrorCodes.Conflict);

    public Task<IReadOnlyList<ServiceClientInfo>> ListAsync(Guid accountId, CancellationToken cancellationToken = default) =>
        guardDb.RunAsync<IReadOnlyList<ServiceClientInfo>>(async db =>
            [.. (await db.ServiceClients.AsNoTracking().Where(c => c.AccountId == accountId).ToListAsync(cancellationToken))
                .OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase).Select(Info)],
            cancellationToken: cancellationToken);

    public Task<ServiceClientInfo?> FindAsync(string clientId, CancellationToken cancellationToken = default) =>
        guardDb.RunAsync(async db =>
            await db.ServiceClients.AsNoTracking().FirstOrDefaultAsync(c => c.ClientId == clientId, cancellationToken) is { } client ? Info(client) : null,
            cancellationToken: cancellationToken);

    public async Task<CheckedServiceClient?> CheckSecretAsync(string clientId, string secret, CancellationToken cancellationToken = default) =>
        await grant.CheckClientSecretAsync(clientId ?? "", secret ?? "", cancellationToken) is { } matched
        && await FindAsync(clientId!, cancellationToken) is { } client && client.Id == matched.Client
            ? new CheckedServiceClient(client, matched.Previous)
            : null;

    public async Task<NewServiceClientSecret> NewSecretAsync(Guid clientId, TimeSpan? overlap = null, CancellationToken cancellationToken = default)
    {
        EnsureOn();
        TimeSpan keep = overlap ?? options.Value.ServiceClients.Overlap;
        if (keep < TimeSpan.Zero || keep > GuardServiceClientOptions.LongestOverlap)
        {
            throw new UserFriendlyException("The previous secret keeps working for zero to 7 days.");
        }

        string secret = NewSecret();
        ServiceClient client = await ChangeAsync(clientId, (db, client, account) =>
        {
            // As making one: no secret for an account that can't take tokens (deactivated, merged or erased).
            EnsureHolds(account);
            DateTime now = DateTime.UtcNow;
            bool ended = client.HasPreviousSecret(now);
            client.ReplaceSecret(PersonalTokens.Hash(secret), Shown(secret), keep, now);
            audit.Add(db, SecurityAuditTypes.ServiceClientNewSecret, Target(account), new
            {
                client = client.Id, clientId = client.ClientId, name = client.Name, secret = client.SecretPrefix,
                previousEndsAt = client.PreviousSecretEndsAt, earlierEnded = ended,
            });
            return ServiceClientChanges.NewSecret;
        }, cancellationToken);
        return new NewServiceClientSecret(Info(client), secret);
    }

    public Task EndPreviousSecretAsync(Guid clientId, CancellationToken cancellationToken = default) =>
        ChangeAsync(clientId, (db, client, account) =>
        {
            if (!client.EndPreviousSecret(DateTime.UtcNow))
            {
                return null;
            }

            audit.Add(db, SecurityAuditTypes.ServiceClientPreviousSecretEnded, Target(account), new { client = client.Id, clientId = client.ClientId, name = client.Name });
            return "";
        }, cancellationToken);

    /// <summary>The longest a deliberate lock may last.</summary>
    public static readonly TimeSpan LongestLock = TimeSpan.FromDays(365);

    public Task LockAsync(Guid clientId, DateTime until, CancellationToken cancellationToken = default)
    {
        until = until.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(until, DateTimeKind.Utc) : until.ToUniversalTime();
        DateTime now = DateTime.UtcNow;
        if (until <= now || until > now + LongestLock)
        {
            throw new UserFriendlyException("Lock the client until a time in the future, at most a year away.");
        }

        return ChangeAsync(clientId, (db, client, account) =>
        {
            client.Lock(until);
            audit.Add(db, SecurityAuditTypes.ServiceClientHeld, Target(account), new { client = client.Id, clientId = client.ClientId, name = client.Name, until });
            return "";
        }, cancellationToken);
    }

    public async Task UnlockAsync(Guid clientId, CancellationToken cancellationToken = default)
    {
        // The addresses wrong secrets locked out: each lock was audited, with its address, by the server that took it, and
        // the rate-limit keys are kept hashed, so the log is how they're found. Those still locked are let back in.
        GuardServiceClientLockout lockout = options.Value.ServiceClients.Lockout;
        TimeSpan window = TimeSpan.FromMinutes(lockout.Minutes);
        List<string?> addresses = await guardDb.RunAsync(async db =>
        {
            Guid accountId = await db.ServiceClients.Where(c => c.Id == clientId).Select(c => (Guid?)c.AccountId).FirstOrDefaultAsync(cancellationToken)
                ?? throw new EntityNotFoundException(typeof(ServiceClient), clientId);
            DateTime since = DateTime.UtcNow - window;
            List<string?> details = await db.SecurityEvents.AsNoTracking()
                .Where(e => e.Type == SecurityAuditTypes.ServiceClientLocked && e.TargetId == accountId && e.Time >= since)
                .Select(e => e.Detail).ToListAsync(cancellationToken);
            return details.Select(d => LockedAddress(d, clientId)).Where(a => a.Locked).Select(a => a.From).Distinct().ToList();
        }, cancellationToken: cancellationToken);

        List<string> cleared = [];
        foreach (string? from in addresses)
        {
            if (await limits.CountAsync(ServiceClientGrant.LockKey(clientId, from), window, cancellationToken) > 0)
            {
                await limits.ResetAsync(ServiceClientGrant.LockKey(clientId, from), cancellationToken);
                await limits.ResetAsync(ServiceClientGrant.FailKey(clientId, from), cancellationToken);
                cleared.Add(from ?? "");
            }
        }

        await ChangeAsync(clientId, (db, client, account) =>
        {
            bool held = client.Unlock(DateTime.UtcNow);
            if (!held && cleared.Count == 0)
            {
                return null;
            }

            audit.Add(db, SecurityAuditTypes.ServiceClientUnlocked, Target(account),
                new { client = client.Id, clientId = client.ClientId, name = client.Name, held, addresses = cleared });
            return "";
        }, cancellationToken);
    }

    /// <summary>The address a lockout entry names, when it's this client's.</summary>
    private static (bool Locked, string? From) LockedAddress(string? detail, Guid clientId)
    {
        if (detail is null)
        {
            return (false, null);
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(detail);
            JsonElement root = doc.RootElement;
            if (!root.TryGetProperty("client", out JsonElement client) || !client.TryGetGuid(out Guid id) || id != clientId)
            {
                return (false, null);
            }

            return (true, root.TryGetProperty("from", out JsonElement from) && from.ValueKind == JsonValueKind.String ? from.GetString() : null);
        }
        catch (JsonException)
        {
            return (false, null);
        }
    }

    public async Task DeleteAsync(Guid clientId, CancellationToken cancellationToken = default)
    {
        Guid applicationId = await guardDb.RunAsync(db => db.ServiceClients.Where(c => c.Id == clientId).Select(c => (Guid?)c.ApplicationId).FirstOrDefaultAsync(cancellationToken),
            cancellationToken: cancellationToken) ?? throw new EntityNotFoundException(typeof(ServiceClient), clientId);

        // The application first, with its tokens, so they stop at once. Asked again after a failure between the two, there's
        // no application left and only the row goes.
        await DeleteApplicationAsync(oidc, applications, applicationId, cancellationToken);

        await guardDb.RunAsync(async db =>
        {
            ServiceClient? client = await db.ServiceClients.FirstOrDefaultAsync(c => c.Id == clientId, cancellationToken);
            if (client is null)
            {
                return;
            }

            Account account = await db.Accounts.AsNoTracking().FirstAsync(a => a.Id == client.AccountId, cancellationToken);
            db.ServiceClients.Remove(client);
            audit.Add(db, SecurityAuditTypes.ServiceClientDeleted, Target(account), new { client = client.Id, clientId = client.ClientId, name = client.Name });
            await db.SaveChangesAsync(cancellationToken);
            await GuardEvents.PublishAsync(events, Changed(client, ServiceClientChanges.Deleted), cancellationToken);
        }, requiresNew: true, cancellationToken, isTransactional: true);
    }

    /// <summary>
    /// Changes a client in one unit of work with its audit entry. <paramref name="change"/> returns null when nothing
    /// changed (nothing is written), an empty string when the change tells no one, or the event's change.
    /// </summary>
    private Task<ServiceClient> ChangeAsync(Guid clientId, Func<Data.GuardDbContext, ServiceClient, Account, string?> change, CancellationToken cancellationToken) =>
        guardDb.RunAsync(async db =>
        {
            ServiceClient client = await db.ServiceClients.FirstOrDefaultAsync(c => c.Id == clientId, cancellationToken)
                ?? throw new EntityNotFoundException(typeof(ServiceClient), clientId);
            Account account = await db.Accounts.AsNoTracking().FirstAsync(a => a.Id == client.AccountId, cancellationToken);
            string? changed = change(db, client, account);
            if (changed is null)
            {
                return client;
            }

            await db.SaveChangesAsync(cancellationToken);
            if (changed.Length > 0)
            {
                await GuardEvents.PublishAsync(events, Changed(client, changed), cancellationToken);
            }

            return client;
        }, requiresNew: true, cancellationToken, isTransactional: true);

    /// <summary>
    /// Deletes an application with its tokens and permissions: a service client's, or an app OAuthApps removes. The tokens go in the database at once,
    /// and what this request's context read of them before is forgotten: a request that read the account's tokens and then
    /// revoked them in bulk (its sessions ended) holds stale copies, and OpenIddict's delete would check them. The
    /// application itself goes through OpenIddict, which forgets it in its cache too.
    /// </summary>
    internal static async Task DeleteApplicationAsync(Data.OidcDbContext oidc, IOpenIddictApplicationManager applications, Guid applicationId,
        CancellationToken cancellationToken)
    {
        await oidc.Set<OpenIddictEntityFrameworkCoreToken<Guid>>().Where(t => t.Application!.Id == applicationId).ExecuteDeleteAsync(cancellationToken);
        await oidc.Set<OpenIddictEntityFrameworkCoreAuthorization<Guid>>().Where(a => a.Application!.Id == applicationId).ExecuteDeleteAsync(cancellationToken);
        foreach (Microsoft.EntityFrameworkCore.ChangeTracking.EntityEntry read in oidc.ChangeTracker.Entries()
            .Where(e => e.Entity is OpenIddictEntityFrameworkCoreToken<Guid> { Application.Id: var t } && t == applicationId
                || e.Entity is OpenIddictEntityFrameworkCoreAuthorization<Guid> { Application.Id: var a } && a == applicationId).ToList())
        {
            read.State = EntityState.Detached;
        }

        if (await applications.FindByIdAsync(applicationId.ToString(), cancellationToken) is { } app)
        {
            await applications.DeleteAsync(app, cancellationToken);
        }
    }

    /// <summary>Refused while the site hasn't turned service clients on: no secret is given that nothing would take.</summary>
    private void EnsureOn()
    {
        if (!options.Value.Features.ServiceClients)
        {
            throw new UserFriendlyException("Service clients are switched off on this site (Guard:Features:ServiceClients).");
        }
    }

    /// <summary>An active service account that holds credentials: not an agent's, not merged. Else not found, or refused.</summary>
    private Task<Account> HolderAsync(Guid accountId, CancellationToken cancellationToken) => guardDb.RunAsync(async db =>
    {
        Account account = await db.Accounts.AsNoTracking().FirstOrDefaultAsync(a => a.Id == accountId && a.IsService, cancellationToken)
            ?? throw new EntityNotFoundException(typeof(Account), accountId);
        EnsureHolds(account);
        return account;
    }, cancellationToken: cancellationToken);

    /// <summary>Refused unless the account may hold credentials now: not an agent's, active, not merged or erased.</summary>
    private static void EnsureHolds(Account account)
    {
        if (account.IsAgent)
        {
            throw new UserFriendlyException($"{account.Username} is an agent's account, which holds no credentials.");
        }

        if (account.Status != AccountStatus.Active || account.MergedIntoId is not null || account.ErasedAt is not null)
        {
            throw new UserFriendlyException($"{account.Username} isn't active, so it can't have clients or new secrets.");
        }
    }

    /// <summary>A name the account's clients don't use yet (ignoring case), and a place left under the site's limit.</summary>
    private async Task EnsureRoomAsync(Data.GuardDbContext db, Account account, string name, CancellationToken cancellationToken)
    {
        string lower = name.ToLowerInvariant();
        List<string> taken = await db.ServiceClients.AsNoTracking().Where(c => c.AccountId == account.Id).Select(c => c.Name).ToListAsync(cancellationToken);
        if (taken.Any(t => t.ToLowerInvariant() == lower))
        {
            throw NameTaken(account, name);
        }

        // Two made at once may both see the last place free, so an account can end one over the limit. That's accepted:
        // the limit bounds what an account collects, it isn't a security boundary, and the name index holds names.
        int most = options.Value.ServiceClients.PerAccount;
        if (taken.Count >= most)
        {
            throw new UserFriendlyException($"{account.Username} has {most} clients, as many as this site allows: delete one first.");
        }
    }

    private static string CheckName(string? name) =>
        (name ?? "").Trim() is { Length: >= 1 and <= 100 } trimmed
            ? trimmed
            : throw new UserFriendlyException("Name the client: 1–100 characters, so you know later which server holds it.");

    private OpenIddictApplicationDescriptor Descriptor(string clientId, string name) => new()
    {
        ClientId = clientId,
        // OpenIddict wants a secret on a confidential application; this one is random, nobody has it, and it's never checked:
        // a service client's secrets are Guard's (docs/service-clients.md).
        ClientSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        ClientType = ClientTypes.Confidential,
        DisplayName = name,
        Permissions =
        {
            Permissions.Endpoints.Token,
            Permissions.GrantTypes.ClientCredentials,
            Permissions.Prefixes.Scope + options.Value.ApiScope,
        },
        Properties =
        {
            [names.Value.AppKindProperty] = JsonSerializer.SerializeToElement(OAuthAgents.ServiceClient),
            // When it was made: retention removes one left without its row (a failure between the two) once it's old.
            [MadeAtProperty] = JsonSerializer.SerializeToElement(DateTime.UtcNow),
        },
    };

    /// <summary>The prefix and 20 random base32 characters (100 bits).</summary>
    private string NewClientId()
    {
        byte[] random = RandomNumberGenerator.GetBytes(20);
        return names.Value.ServiceClientIdPrefix + new string([.. random.Select(b => Base32[b & 31])]);
    }

    /// <summary>The prefix and 43 base64url characters: 256 random bits.</summary>
    private string NewSecret() =>
        names.Value.ServiceClientSecretPrefix + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private string Shown(string secret) => secret[..(names.Value.ServiceClientSecretPrefix.Length + ShownCharacters)];

    private static AuditTarget Target(Account account) => new("Account", account.Id, account.Username);

    private static ServiceClientChangedEto Changed(ServiceClient client, string change) => new(client.Id, client.AccountId, client.ClientId, client.Name, change);

    internal static ServiceClientInfo Info(ServiceClient c)
    {
        DateTime now = DateTime.UtcNow;
        return new(c.Id, c.AccountId, c.Name, c.ClientId, c.SecretPrefix, c.Access, c.ResourceIds, c.Tools, c.CreatedAt, c.SecretMadeAt,
            c.HasPreviousSecret(now) ? c.PreviousSecretEndsAt : null, c.LastUsedAt, c.LastUsedFrom, c.IsLocked(now) ? c.LockedUntil : null);
    }
}
