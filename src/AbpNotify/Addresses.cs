using System.Security.Cryptography;
using System.Text;
using AbpGuard;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Volo.Abp;
using Volo.Abp.DependencyInjection;

namespace AbpNotify;

/// <summary>A channel that reaches people one by one, as its person sees it: whether it's set up, and their address on it.</summary>
/// <remarks>Address is the verified one, or the one typed while nothing is verified; PendingAddress is the one a code waits for.</remarks>
public sealed record MyChannelDto(string Channel, string Name, bool PeopleTypeAddress, string? AddressHint, bool Ready, string? Address, bool Verified, bool Pending,
    string? PendingAddress = null);

public sealed record ChannelAddressInput(string Address);

public sealed record ChannelCodeInput(string Code);

/// <summary>
/// People's addresses on channels: verified ones for channels to use; a typed one waits for the code the channel sent
/// to it. A code is six digits, good for ten minutes and five tries, kept protected; a person gets at most one a minute,
/// five an hour and ten a day on a channel, and a verified address keeps working until the new one is verified.
/// </summary>
[ExposeServices(typeof(INotifyAddresses), typeof(INotifyReach), typeof(ChannelAddressBook))]
public sealed class ChannelAddressBook(IServiceScopeFactory scopes, IServiceProvider services, INotifyChannels channels, IOptions<NotifyOptions> options,
    IDataProtectionProvider protection)
    : INotifyAddresses, INotifyReach, ITransientDependency
{
    public const string CodeTemplate = "channel.code";
    private static readonly TimeSpan CodeLife = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan ResendWait = TimeSpan.FromMinutes(1);
    private const int MaxPendingPerAddress = 3;
    private const int MaxTries = 5;
    private const int MaxCodesPerHour = 5;
    private const int MaxCodesPerDay = 10;

    /// <summary>The Data Protection purpose codes are kept under: never change it while a code is waiting.</summary>
    public const string CodePurpose = "AbpNotify.ChannelCodes.v1";

    public async Task<string?> AddressAsync(Guid accountId, string channel, CancellationToken cancellationToken = default)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<INotifyDbContext>().ChannelAddresses.AsNoTracking()
            .Where(a => a.AccountId == accountId && a.Channel == channel && a.VerifiedAt != null).Select(a => a.Address).FirstOrDefaultAsync(cancellationToken);
    }

    public async Task RememberAsync(Guid accountId, string channel, string address, CancellationToken cancellationToken = default)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        DateTime now = DateTime.UtcNow;
        INotifyDbContext db = scope.ServiceProvider.GetRequiredService<INotifyDbContext>();
        NotifyTable t = NotifyTable.Of<ChannelAddress>(db);
        (string addressColumn, string verified, string updated) = (t[nameof(ChannelAddress.Address)], t[nameof(ChannelAddress.VerifiedAt)], t[nameof(ChannelAddress.UpdatedAt)]);
        await db.Database.ExecuteSqlRawAsync($$"""
            INSERT INTO {{t.Name}} ({{t.Columns(nameof(ChannelAddress.AccountId), nameof(ChannelAddress.Channel), nameof(ChannelAddress.Address),
                nameof(ChannelAddress.VerifiedAt), nameof(ChannelAddress.CodeTries), nameof(ChannelAddress.UpdatedAt))}})
            VALUES ({0}, {1}, {2}, {3}, 0, {4})
            ON CONFLICT ({{t.Columns(nameof(ChannelAddress.AccountId), nameof(ChannelAddress.Channel))}}) DO UPDATE SET {{addressColumn}} = EXCLUDED.{{addressColumn}},
                {{verified}} = EXCLUDED.{{verified}}, {{t[nameof(ChannelAddress.CodeHash)]}} = NULL, {{t[nameof(ChannelAddress.CodeExpiresAt)]}} = NULL,
                {{t[nameof(ChannelAddress.CodeTries)]}} = 0, {{t[nameof(ChannelAddress.PendingAddress)]}} = NULL, {{updated}} = EXCLUDED.{{updated}}
            """, [accountId, channel, address, now, now], cancellationToken);
    }

    /// <summary>Whether the person has a verified address on a channel that reaches people one by one and is set up.</summary>
    public async Task<bool> ReachesAsync(Guid accountId, string channel, CancellationToken cancellationToken) =>
        (await MineAsync(accountId, cancellationToken)).Any(x => x.Channel == channel && x.Ready && x.Verified);

    /// <summary>The channels that reach people one by one, and the person's address on each.</summary>
    public async Task<List<MyChannelDto>> MineAsync(Guid me, CancellationToken cancellationToken)
    {
        Dictionary<string, ChannelAddress> mine;
        await using (AsyncServiceScope scope = scopes.CreateAsyncScope())
        {
            mine = await scope.ServiceProvider.GetRequiredService<INotifyDbContext>().ChannelAddresses.AsNoTracking().Where(a => a.AccountId == me)
                .ToDictionaryAsync(a => a.Channel, cancellationToken);
        }

        List<MyChannelDto> found = [];
        await using INotifyChannelsLease lease = await channels.LeaseAsync(cancellationToken);
        foreach (NotifyChannelEntry entry in lease.Items)
        {
            if (entry.Channel is not IPersonalNotifyChannel personal)
            {
                continue;
            }

            ChannelAddress? address = mine.GetValueOrDefault(entry.Key);
            found.Add(new MyChannelDto(entry.Key, personal.Name, personal.PeopleTypeAddress, personal.AddressHint, await entry.Channel.ReadyAsync(cancellationToken),
                address?.Address is { Length: > 0 } a ? a : null, address?.VerifiedAt is not null, address is { CodeHash: not null },
                address is { CodeHash: not null } ? address.PendingAddress : null));
        }

        return found;
    }

    /// <summary>Sends a code to a typed address; it's used once the code comes back.</summary>
    public async Task<List<MyChannelDto>> StartAsync(Guid me, string channelKey, string typed, CancellationToken cancellationToken)
    {
        string address;
        await using (INotifyChannelsLease lease = await channels.LeaseAsync(cancellationToken))
        {
            INotifyChannel channel = lease.Items.Where(i => i.Key == channelKey).Select(i => i.Channel).FirstOrDefault()
                ?? throw new UserFriendlyException($"There's no channel \"{channelKey}\".");
            if (channel is not IPersonalNotifyChannel { PeopleTypeAddress: true } personal)
            {
                throw new UserFriendlyException($"Addresses on {channelKey} aren't typed; it finds yours.");
            }

            if (!await channel.ReadyAsync(cancellationToken))
            {
                throw new UserFriendlyException($"{personal.Name} isn't set up on this site yet.");
            }

            address = personal.Normalize(typed ?? "") ?? throw new UserFriendlyException($"\"{typed}\" isn't an address {personal.Name} can reach ({personal.AddressHint}).");
        }

        string code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");
        DateTime now = DateTime.UtcNow;
        await using (AsyncServiceScope scope = scopes.CreateAsyncScope())
        {
            INotifyDbContext db = scope.ServiceProvider.GetRequiredService<INotifyDbContext>();
            ChannelAddress? row = await db.ChannelAddresses.FirstOrDefaultAsync(a => a.AccountId == me && a.Channel == channelKey, cancellationToken);
            // A code costs the site a message and reaches someone's phone: one a minute, five an hour and ten a day for
            // a person on a channel, and codes for a few other people at once to a number.
            if (row is { CodeHash: not null } && row.UpdatedAt > now - ResendWait)
            {
                throw SentAMomentAgo();
            }

            // A code whose tries are spent stays spent until its ten minutes end: asking again doesn't start them over.
            if (row is { CodeHash: not null } && row.CodeTries >= MaxTries && row.CodeExpiresAt > now)
            {
                throw new UserFriendlyException($"Too many wrong codes; ask for a new one in {MinutesUntil(row.CodeExpiresAt.Value, now)}.", GuardErrorCodes.TooManyRequests);
            }

            List<DateTime> sentToday = [.. (row?.CodesSentAt ?? []).Where(t => t > now.AddDays(-1))];
            if (sentToday.Count(t => t > now.AddHours(-1)) >= MaxCodesPerHour || sentToday.Count >= MaxCodesPerDay)
            {
                DateTime next = sentToday.Count >= MaxCodesPerDay ? sentToday.Min().AddDays(1) : sentToday.Where(t => t > now.AddHours(-1)).Min().AddHours(1);
                throw new UserFriendlyException($"Enough codes were sent for now; ask for another in {MinutesUntil(next, now)}.", GuardErrorCodes.TooManyRequests);
            }

            int others = await db.ChannelAddresses.CountAsync(a => a.Channel == channelKey && a.PendingAddress == address && a.AccountId != me
                && a.CodeHash != null && a.UpdatedAt > now.AddHours(-1), cancellationToken);
            if (others >= MaxPendingPerAddress)
            {
                throw new UserFriendlyException($"Codes were sent to {address} for others lately; try again in an hour.", GuardErrorCodes.TooManyRequests);
            }

            // Asking again for the same address within its ten minutes keeps the tries and the ten minutes the last code had.
            bool again = row is { CodeHash: not null } && row.PendingAddress == address && row.CodeExpiresAt > now;
            (int tries, DateTime expires) = again ? (row!.CodeTries, row.CodeExpiresAt!.Value) : (0, now + CodeLife);
            bool added = row is null;
            if (row is null)
            {
                db.ChannelAddresses.Add(row = new ChannelAddress { AccountId = me, Channel = channelKey, Address = address });
            }
            else if (row.VerifiedAt is null)
            {
                row.Address = address; // nothing verified yet: the typed address is the one shown
            }

            // A verified address keeps working until the new one is verified.
            (row.PendingAddress, row.CodeHash, row.CodeExpiresAt, row.CodeTries, row.CodesSentAt, row.UpdatedAt) =
                (address, Protect(me, code), expires, tries, [.. sentToday, now], now);
            try
            {
                await db.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException) when (added)
            {
                throw SentAMomentAgo(); // the same person asked twice at once: the other request sends the code
            }
        }

        NotifySent sent = await services.GetRequiredService<INotifyMessenger>().SendAsync(new NotifyMessage(CodeTemplate, [NotifyRecipient.Address(address)],
            new Dictionary<string, object?> { ["code"] = code }, channelKey, Source: "channel-code") { Secret = true }, cancellationToken);
        if (sent.Sent == 0)
        {
            throw new UserFriendlyException($"The code couldn't be sent to {address}; check it and try again.");
        }

        return await MineAsync(me, cancellationToken);
    }

    /// <summary>Looks the person up on a channel that finds addresses itself (Slack, by their email), and keeps what it finds.</summary>
    public async Task<List<MyChannelDto>> FindAsync(Guid me, string channelKey, CancellationToken cancellationToken)
    {
        await using (INotifyChannelsLease lease = await channels.LeaseAsync(cancellationToken))
        {
            INotifyChannel channel = lease.Items.Where(i => i.Key == channelKey).Select(i => i.Channel).FirstOrDefault()
                ?? throw new UserFriendlyException($"There's no channel \"{channelKey}\".");
            if (channel is not IPersonalNotifyChannel { PeopleTypeAddress: false } personal)
            {
                throw new UserFriendlyException($"Type your address on {channelKey}; it doesn't find people.");
            }

            NotifyPerson person = await services.GetRequiredService<INotifyPeople>().PeopleAsync([me], cancellationToken) is [var found, ..]
                ? found
                : throw new UserFriendlyException("Your account isn't active.");
            if (await channel.AddressAsync(person, cancellationToken) is null)
            {
                throw new UserFriendlyException(channelKey == PushChannel.ChannelKey
                    ? $"No phone of yours is registered: sign in to the {options.Value.ApplicationName} app on your phone, and it registers itself."
                    : $"{personal.Name} doesn't know you by {person.Email ?? "your email"}.");
            }
        }

        return await MineAsync(me, cancellationToken);
    }

    /// <summary>Verifies a typed address with the code sent to it.</summary>
    public async Task<List<MyChannelDto>> VerifyAsync(Guid me, string channelKey, string code, CancellationToken cancellationToken)
    {
        await using (AsyncServiceScope scope = scopes.CreateAsyncScope())
        {
            INotifyDbContext db = scope.ServiceProvider.GetRequiredService<INotifyDbContext>();
            ChannelAddress row = await db.ChannelAddresses.FirstOrDefaultAsync(a => a.AccountId == me && a.Channel == channelKey && a.CodeHash != null, cancellationToken)
                ?? throw new UserFriendlyException("No code is waiting for this channel; ask for one first.");
            DateTime now = DateTime.UtcNow;
            if (row.CodeExpiresAt < now)
            {
                throw new UserFriendlyException("That code has run out; ask for a new one.");
            }

            if (row.CodeTries >= MaxTries)
            {
                throw new UserFriendlyException($"Too many wrong codes; ask for a new one in {MinutesUntil(row.CodeExpiresAt!.Value, now)}.", GuardErrorCodes.TooManyRequests);
            }

            if (!Matches(me, row.CodeHash!, (code ?? "").Trim()))
            {
                row.CodeTries++;
                await db.SaveChangesAsync(cancellationToken);
                throw new UserFriendlyException("That isn't the code we sent.");
            }

            (row.Address, row.VerifiedAt, row.PendingAddress, row.CodeHash, row.CodeExpiresAt, row.CodeTries, row.UpdatedAt) =
                (row.PendingAddress ?? row.Address, now, null, null, null, 0, now);
            await db.SaveChangesAsync(cancellationToken);
        }

        return await MineAsync(me, cancellationToken);
    }

    public async Task<List<MyChannelDto>> RemoveAsync(Guid me, string channelKey, CancellationToken cancellationToken)
    {
        if (channelKey == PushChannel.ChannelKey)
        {
            // The push channel's address is the person's phones: removing it forgets them.
            await services.GetRequiredService<DeviceBook>().UnregisterAllAsync(me, cancellationToken);
            return await MineAsync(me, cancellationToken);
        }

        await using (AsyncServiceScope scope = scopes.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<INotifyDbContext>().ChannelAddresses.Where(a => a.AccountId == me && a.Channel == channelKey)
                .ExecuteDeleteAsync(cancellationToken);
        }

        return await MineAsync(me, cancellationToken);
    }

    private static UserFriendlyException SentAMomentAgo() =>
        new("A code was sent a moment ago; wait a minute before asking for another.", GuardErrorCodes.TooManyRequests);

    private static string MinutesUntil(DateTime then, DateTime now) =>
        Math.Max(1, (int)Math.Ceiling((then - now).TotalMinutes)) is var m && m == 1 ? "a minute" : $"{m} minutes";

    // The code is kept protected with the application's key ring, not hashed: six digits under a hash fall to anyone who
    // reads the table, and a protected one needs the keys as well.
    private IDataProtector Codes => protection.CreateProtector(CodePurpose);

    private string Protect(Guid account, string code) => Codes.Protect($"{account:N}:{code}");

    private bool Matches(Guid account, string kept, string code)
    {
        string expected;
        try
        {
            expected = Codes.Unprotect(kept);
        }
        catch (CryptographicException)
        {
            return false; // kept under keys no longer here, or a hash kept before: ask again
        }

        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes($"{account:N}:{code}"));
    }
}
