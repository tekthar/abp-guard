using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Volo.Abp;

namespace AbpNotify;

/// <summary>A group's members, where the application has groups: active accounts, directly or through nested groups.</summary>
public interface INotifyGroups
{
    Task<IReadOnlyList<Guid>> MembersAsync(Guid groupId, CancellationToken cancellationToken);
}

/// <summary>
/// Who is under a legal hold now, by account and by address (emails in lower case): the log keeps their messages past
/// their days. AbpNotify.Guard gives Guard's holds; an application with holds of its own registers its own.
/// </summary>
public interface INotifyMailHolds
{
    Task<(IReadOnlyList<Guid> Accounts, IReadOnlyList<string> Addresses)> HeldAsync(CancellationToken cancellationToken);
}

/// <summary>
/// A recipient's own address to reply to, where the application tags replies (so a reply shows whom it was made for):
/// for a message whose <see cref="NotifyMessage.TagReplyTo"/> asks. Without one, replies go to the message's address.
/// </summary>
public interface INotifyReplyTo
{
    Task<string> TagAsync(string replyTo, Guid? accountId, string address, CancellationToken cancellationToken);
}

/// <summary>Wakes the outbox's worker on the application's other servers.</summary>
public interface INotifyOutboxBroadcast
{
    void WakeOthers();
}

/// <summary>Wakes the outbox's worker when a message is left for it: here, and through <see cref="INotifyOutboxBroadcast"/> on the others.</summary>
public sealed class NotifyOutboxWakeup(IEnumerable<INotifyOutboxBroadcast> broadcasts)
{
    private readonly SemaphoreSlim _signal = new(0, 1);

    public void Wake()
    {
        WakeHere();
        foreach (INotifyOutboxBroadcast broadcast in broadcasts)
        {
            broadcast.WakeOthers();
        }
    }

    public void WakeHere()
    {
        try
        {
            _signal.Release();
        }
        catch (SemaphoreFullException)
        {
            // already woken
        }
    }

    public async Task WaitAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        try
        {
            await _signal.WaitAsync(timeout, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }
}

/// <summary>
/// The outbox: every channel's messages go out through it and are kept in the log. It finds the recipients (people once
/// each, groups' members, addresses typed alone), renders the template for each in their language and time zone, logs
/// each message before it's delivered, delivers it, and tries again after a growing wait (<see cref="MailLogEntry.Backoff"/>)
/// when delivery fails. A secret (a link or a code: the message says so, or its template does) goes as rendered, now and
/// once; the log keeps a placeholder, and it's never tried again.
/// </summary>
public class NotifyOutbox(
    IServiceScopeFactory scopes, INotifyChannels channels, INotifyTemplates templates, INotifyPeople people, IEnumerable<INotifyGroups> groups,
    IEnumerable<INotifyReplyTo> replyTo, MailSender mail, NotifyOutboxWakeup wakeup, IOptions<NotifyOptions> notify, IOptions<NotifyMailOptions> options,
    ILogger<NotifyOutbox> logger) : INotifyMessenger
{
    public bool HasTemplate(string key) => templates.Has(key);

    public async Task<NotifySent> SendAsync(NotifyMessage message, CancellationToken cancellationToken)
    {
        if (!templates.Has(message.Template))
        {
            throw new UserFriendlyException($"There's no template '{message.Template}'.");
        }

        string kind = templates.KindOf(message.Template);
        string key = message.Channel ?? notify.Value.MailChannel;
        await using INotifyChannelsLease lease = await channels.LeaseAsync(cancellationToken);
        INotifyChannel channel = Find(lease, key) ?? throw new UserFriendlyException($"There's no channel '{key}'.");
        if (!channel.Kinds.Contains(kind))
        {
            throw new UserFriendlyException($"The {key} channel doesn't carry {kind} templates.");
        }

        HashSet<Guid> ids = [];
        List<NotifyRecipient> addresses = [];
        foreach (NotifyRecipient to in message.To)
        {
            switch (to.Kind)
            {
                case NotifyRecipient.PersonKind when Guid.TryParse(to.Value, out Guid account):
                    ids.Add(account);
                    break;
                case NotifyRecipient.GroupKind when Guid.TryParse(to.Value, out Guid group):
                    INotifyGroups source = groups.LastOrDefault() ?? throw new UserFriendlyException("This application has no groups to send to.");
                    ids.UnionWith(await source.MembersAsync(group, cancellationToken));
                    break;
                case NotifyRecipient.AddressKind when channel.IsAddress(to.Value.Trim()):
                    addresses.Add(to with { Value = to.Value.Trim() });
                    break;
                case NotifyRecipient.AddressKind:
                    throw new UserFriendlyException($"'{to.Value}' isn't an address the {key} channel can deliver to.");
                default:
                    throw new UserFriendlyException($"'{to.Kind}: {to.Value}' isn't a recipient: a person, a group or an address.");
            }
        }

        bool secret = message.Secret || templates.IsSecret(message.Template);
        string domain = await mail.DomainAsync(cancellationToken);
        DateTime now = DateTime.UtcNow;
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        List<MailLogEntry> entries = [];
        int unreachable = 0;
        foreach (NotifyPerson person in await people.PeopleAsync(ids, cancellationToken))
        {
            string? address = await channel.AddressAsync(person, cancellationToken);
            if (address is null)
            {
                unreachable++;
            }
            else if (seen.Add(address))
            {
                entries.Add(await RenderAsync(message, key, address, person.Name, person, domain, now, secret, cancellationToken));
            }
        }

        foreach (NotifyRecipient to in addresses.Where(a => seen.Add(a.Value)))
        {
            entries.Add(await RenderAsync(message, key, to.Value, to.Name, null, domain, now, secret, cancellationToken));
        }

        // A secret goes as rendered, now and once; the log keeps a placeholder, and the worker never takes it.
        Dictionary<Guid, NotifyDelivery> secrets = secret ? entries.ToDictionary(e => e.Id, e => e.Delivery()) : [];
        string placeholder = options.Value.SecretPlaceholder;
        foreach (MailLogEntry entry in secret ? entries : [])
        {
            (entry.Subject, entry.Markdown, entry.Text, entry.Html) = (entry.Subject is null ? null : placeholder, placeholder, placeholder, placeholder);
            (entry.MaxAttempts, entry.NextAttemptAt) = (1, null);
        }

        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        db.MailLog.AddRange(entries);
        await db.SaveChangesAsync(cancellationToken); // logged before delivery: a crash mid-send leaves it for the worker

        if (message.Later && !secret)
        {
            wakeup.Wake();
            return Result(entries, unreachable, sent: 0);
        }

        foreach (MailLogEntry entry in entries.Where(e => e.Status == MailStatus.Queued))
        {
            await DeliverAsync(channel, entry, cancellationToken, secrets.GetValueOrDefault(entry.Id));
        }

        await db.SaveChangesAsync(cancellationToken);
        return Result(entries, unreachable, entries.Count(e => e.Status == MailStatus.Sent));
    }

    /// <summary>
    /// Tries a queued or failed message again now, with one more try if it had used them up (an admin asked). Null when
    /// there's no such message; refused for one sent, one coming in, or a secret (its text isn't kept).
    /// </summary>
    public async Task<MailLogEntry?> RetryAsync(Guid id, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        MailLogEntry? entry = await db.MailLog.FirstOrDefaultAsync(e => e.Id == id, cancellationToken);
        if (entry is null)
        {
            return null;
        }

        if (entry.Direction != MailDirection.Out || entry.Status == MailStatus.Sent || IsSecret(entry))
        {
            throw new UserFriendlyException(entry.Status == MailStatus.Sent ? "This message was sent." : "This message can't be sent again.");
        }

        entry.MaxAttempts = Math.Max(entry.MaxAttempts, entry.Attempts + 1);
        entry.Status = MailStatus.Queued;
        entry.NextAttemptAt = DateTime.UtcNow + MailLogEntry.Claim;
        await db.SaveChangesAsync(cancellationToken);
        await DeliverAsync(entry, cancellationToken);
        await db.SaveChangesAsync(cancellationToken);
        return entry;
    }

    /// <summary>Whether a logged message was a secret: its text is a placeholder, this one or one of before.</summary>
    public bool IsSecret(MailLogEntry entry) =>
        entry.Markdown is null || entry.Markdown == options.Value.SecretPlaceholder || options.Value.FormerSecretPlaceholders.Contains(entry.Markdown);

    /// <summary>
    /// Delivers queued messages that are due (the worker): each is claimed first by moving its next try on with a
    /// conditional update, so two servers never both send it.
    /// </summary>
    public async Task<int> SweepAsync(int max, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        DateTime now = DateTime.UtcNow;
        List<Guid> due = await db.MailLog.AsNoTracking()
            .Where(e => e.Direction == MailDirection.Out && e.Status == MailStatus.Queued && e.NextAttemptAt != null && e.NextAttemptAt <= now)
            .OrderBy(e => e.NextAttemptAt).Select(e => e.Id).Take(max).ToListAsync(cancellationToken);
        int done = 0;
        foreach (Guid id in due)
        {
            DateTime claimed = DateTime.UtcNow + MailLogEntry.Claim;
            if (await db.MailLog.Where(e => e.Id == id && e.Status == MailStatus.Queued && e.NextAttemptAt <= now)
                    .ExecuteUpdateAsync(u => u.SetProperty(e => e.NextAttemptAt, claimed), cancellationToken) != 1)
            {
                continue; // another server took it
            }

            MailLogEntry entry = await db.MailLog.FirstAsync(e => e.Id == id, cancellationToken);
            await DeliverAsync(entry, cancellationToken);
            await db.SaveChangesAsync(cancellationToken);
            done++;
        }

        return done;
    }

    private async Task DeliverAsync(MailLogEntry entry, CancellationToken cancellationToken)
    {
        await using INotifyChannelsLease lease = await channels.LeaseAsync(cancellationToken);
        if (Find(lease, entry.Channel) is { } channel)
        {
            await DeliverAsync(channel, entry, cancellationToken);
        }
        else
        {
            entry.Undelivered($"The channel '{entry.Channel}' isn't available: its plugin may be off.", DateTime.UtcNow);
        }
    }

    private async Task DeliverAsync(INotifyChannel channel, MailLogEntry entry, CancellationToken cancellationToken, NotifyDelivery? secret = null)
    {
        try
        {
            await channel.DeliverAsync(secret ?? entry.Delivery(), cancellationToken);
            entry.Delivered(DateTime.UtcNow);
        }
        catch (Exception ex) when (ex is not OperationCanceledException && secret is not null)
        {
            // A secret's text never reaches a log or the message's error, which a transport's exception may quote.
            logger.LogWarning("Delivering secret message {Id} through {Channel} failed: {Type}.", entry.Id, entry.Channel, ex.GetType().Name);
            entry.Undelivered($"The delivery failed ({ex.GetType().Name}). A secret's error isn't kept, as it may quote its text.", DateTime.UtcNow);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Delivering message {Id} to {Address} through {Channel} failed (try {Attempt}).", entry.Id, entry.Address, entry.Channel, entry.Attempts + 1);
            entry.Undelivered(ex.Message, DateTime.UtcNow);
        }
    }

    /// <summary>A log entry for one recipient, rendered in their language and time zone; failed when the template doesn't render.</summary>
    private async Task<MailLogEntry> RenderAsync(NotifyMessage message, string channel, string address, string? name, NotifyPerson? person, string domain,
        DateTime now, bool secret, CancellationToken cancellationToken)
    {
        Guid id = Guid.NewGuid();
        string? language = person?.Language ?? message.Language;
        string zone = person?.TimeZone ?? message.TimeZone ?? templates.DefaultTimeZone;
        MailLogEntry entry = new(id, MailDirection.Out, channel)
        {
            Template = message.Template,
            Source = message.Source,
            ScopeId = message.ScopeId,
            SubjectId = message.SubjectId,
            SubjectKey = message.SubjectKey,
            AccountId = person?.Id,
            Address = address,
            Name = name,
            Language = language,
            MessageId = $"<{id:N}@{domain}>",
            ReplyTo = message is { TagReplyTo: true, ReplyTo: { } answers } && replyTo.LastOrDefault() is { } tags
                ? await tags.TagAsync(answers, person?.Id, address, cancellationToken)
                : message.ReplyTo,
            Thread = message.Thread,
            MaxAttempts = message.Retry && !secret ? MailLogEntry.Backoff.Count + 1 : 1,
            CreatedAt = now,
        };
        Dictionary<string, object?> model = new(message.Model, StringComparer.Ordinal)
        {
            ["recipient"] = new Dictionary<string, object?>
            {
                ["name"] = name ?? address,
                ["email"] = person?.Email ?? (channel == notify.Value.MailChannel ? address : null),
                ["language"] = language,
                ["time_zone"] = zone,
            },
        };
        try
        {
            NotifyRendered rendered = await templates.RenderAsync(message.Template, message.ScopeId, language, zone, model, cancellationToken);
            (entry.Language, entry.Subject, entry.Markdown, entry.Text, entry.Html) = (rendered.Language, rendered.Subject, rendered.Markdown, rendered.Text, rendered.Html);
            // This send delivers it, and the worker takes it only if this one dies; one sent later is due for the worker now.
            entry.NextAttemptAt = message.Later && !secret ? now : now + MailLogEntry.Claim;
        }
        catch (NotifyTemplateException ex)
        {
            entry.Status = MailStatus.Failed;
            entry.Error = $"The template didn't render: {ex.Message}";
        }

        return entry;
    }

    private static NotifySent Result(List<MailLogEntry> entries, int unreachable, int sent) =>
        new(sent, entries.Count(e => e.Status == MailStatus.Queued), entries.Count(e => e.Status == MailStatus.Failed), unreachable, [.. entries.Select(e => e.Id)]);

    private static INotifyChannel? Find(INotifyChannelsLease lease, string key) => lease.Items.FirstOrDefault(i => i.Key == key)?.Channel;
}

/// <summary>
/// Delivers queued messages when they're due: every 30 seconds, and at once when one is left for it. Once an hour it
/// removes log entries older than <c>{Section}:KeepDays</c> (180 by default; 0 keeps them all), but what still waits.
/// </summary>
public sealed class NotifyOutboxWorker(IServiceScopeFactory scopes, IConfiguration configuration, NotifyOutboxWakeup wakeup, IOptions<NotifyMailOptions> options,
    ILogger<NotifyOutboxWorker> logger) : BackgroundService
{
    private DateTime _pruned = DateTime.MinValue;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await wakeup.WaitAsync(TimeSpan.FromSeconds(30), stoppingToken);
            try
            {
                await using AsyncServiceScope scope = scopes.CreateAsyncScope();
                await scope.ServiceProvider.GetRequiredService<NotifyOutbox>().SweepAsync(50, stoppingToken);
                if (DateTime.UtcNow - _pruned > TimeSpan.FromHours(1))
                {
                    await PruneAsync(scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>(), scope.ServiceProvider.GetServices<INotifyMailHolds>(),
                        stoppingToken);
                    _pruned = DateTime.UtcNow;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "The outbox's sweep failed; it runs again shortly.");
            }
        }
    }

    /// <summary>The days the log keeps a message (<c>{Section}:KeepDays</c>, 180 by default; 0 keeps them all).</summary>
    public static int KeepDays(IConfiguration configuration, string section = "Mail") => configuration.GetValue($"{section}:KeepDays", 180);

    /// <summary>
    /// Removes messages past their days, but those still waiting and those of anyone under a legal hold
    /// (<see cref="INotifyMailHolds"/>, by account or address); nothing when another job keeps the log
    /// (<see cref="NotifyMailOptions.PruneLog"/> off).
    /// </summary>
    internal async Task<int> PruneAsync(INotifyMailDbContext db, IEnumerable<INotifyMailHolds> holds, CancellationToken cancellationToken)
    {
        int days = KeepDays(configuration, options.Value.ConfigurationSection);
        if (days <= 0 || !options.Value.PruneLog)
        {
            return 0;
        }

        DateTime before = DateTime.UtcNow.AddDays(-days);
        (IReadOnlyList<Guid> heldAccounts, IReadOnlyList<string> heldAddresses) = holds.LastOrDefault() is { } held
            ? await held.HeldAsync(cancellationToken)
            : ([], []);
        int removed = await db.MailLog
            .Where(e => e.CreatedAt < before && e.Status != MailStatus.Queued)
            .Where(e => e.AccountId == null || !heldAccounts.Contains(e.AccountId.Value))
            .Where(e => !heldAddresses.Contains(e.Address.ToLower()))
            .ExecuteDeleteAsync(cancellationToken);
        if (removed > 0)
        {
            logger.LogInformation("Removed {Count} messages older than {Days} days from the log.", removed, days);
        }

        return removed;
    }
}

/// <summary>A message in the log, without its bodies: who, what about, and how its delivery went.</summary>
public sealed record MailLogSummaryDto(
    Guid Id, string Direction, string Channel, string Status, string? Template, string? Source, Guid? ScopeId, Guid? SubjectId, string? SubjectKey,
    Guid? AccountId, string Address, string? Name, string? Subject, int Attempts, int MaxAttempts, string? Error, DateTime CreatedAt, DateTime? SentAt,
    DateTime? NextAttemptAt);

/// <summary>A message with its bodies as the person got them (plain text and HTML), its language and Message-ID.</summary>
public sealed record MailLogDto(
    Guid Id, string Direction, string Channel, string Status, string? Template, string? Source, Guid? ScopeId, Guid? SubjectId, string? SubjectKey,
    Guid? AccountId, string Address, string? Name, string? Subject, int Attempts, int MaxAttempts, string? Error, DateTime CreatedAt, DateTime? SentAt,
    DateTime? NextAttemptAt, string? Language, string MessageId, string Text, string Html);

public sealed record MailLogPageDto(int Total, List<MailLogSummaryDto> Items);

/// <summary>The log: the site's, newest first, or one subject's.</summary>
public class NotifyMailLog(IServiceScopeFactory scopes)
{
    public const int MaxTake = 200;

    /// <summary>The site's log, newest first: by status, and text found in the address, name, subject or subject's key.</summary>
    public async Task<MailLogPageDto> ListAsync(string? status, string? text, int skip, int take, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        IQueryable<MailLogEntry> q = db.MailLog.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(status))
        {
            q = q.Where(e => e.Status == status);
        }

        if (!string.IsNullOrWhiteSpace(text))
        {
            // Any database's LIKE, made case-blind by lowering both sides; the search's own % and _ are matched as typed.
            string like = "%" + text.Trim().ToLowerInvariant().Replace(@"\", @"\\").Replace("%", @"\%").Replace("_", @"\_") + "%";
            q = q.Where(e => EF.Functions.Like(e.Address.ToLower(), like, @"\") || EF.Functions.Like((e.Name ?? "").ToLower(), like, @"\")
                || EF.Functions.Like((e.Subject ?? "").ToLower(), like, @"\") || EF.Functions.Like((e.SubjectKey ?? "").ToLower(), like, @"\"));
        }

        int total = await q.CountAsync(cancellationToken);
        List<MailLogEntry> rows = await q.OrderByDescending(e => e.CreatedAt).ThenBy(e => e.Id).Skip(Math.Max(0, skip)).Take(Math.Clamp(take, 1, MaxTake))
            .ToListAsync(cancellationToken);
        return new MailLogPageDto(total, [.. rows.Select(Summary)]);
    }

    /// <summary>A subject's messages, newest first (at most 200).</summary>
    public async Task<List<MailLogSummaryDto>> ForSubjectAsync(Guid subjectId, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        List<MailLogEntry> rows = await db.MailLog.AsNoTracking().Where(e => e.SubjectId == subjectId).OrderByDescending(e => e.CreatedAt).Take(MaxTake)
            .ToListAsync(cancellationToken);
        return [.. rows.Select(Summary)];
    }

    public async Task<MailLogDto?> GetAsync(Guid id, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        MailLogEntry? e = await db.MailLog.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, cancellationToken);
        return e is null ? null : Dto(e);
    }

    public static MailLogDto Dto(MailLogEntry e) =>
        new(e.Id, e.Direction, e.Channel, e.Status, e.Template, e.Source, e.ScopeId, e.SubjectId, e.SubjectKey, e.AccountId, e.Address, e.Name, e.Subject,
            e.Attempts, e.MaxAttempts, e.Error, e.CreatedAt, e.SentAt, e.NextAttemptAt, e.Language, e.MessageId, e.Text, e.Html);

    public static MailLogSummaryDto Summary(MailLogEntry e) =>
        new(e.Id, e.Direction, e.Channel, e.Status, e.Template, e.Source, e.ScopeId, e.SubjectId, e.SubjectKey, e.AccountId, e.Address, e.Name, e.Subject,
            e.Attempts, e.MaxAttempts, e.Error, e.CreatedAt, e.SentAt, e.NextAttemptAt);
}
