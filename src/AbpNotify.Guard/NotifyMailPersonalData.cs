using System.Text.Json.Nodes;
using AbpGuard;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AbpNotify.Guard;

/// <summary>
/// The message log in Guard's data map, for an application that doesn't keep its own (<see cref="NotifyGuardOptions.PersonalData"/>):
/// what was sent to people or about them, by account and by address, kept its days (the retention rule
/// <see cref="Rule"/>, <c>Mail:KeepDays</c>'s default), exported, erased and swept. The mail server's settings hold
/// nothing about people. A legal hold is Guard's to check before an erasure; a sweep leaves alone the messages of
/// someone under one.
/// </summary>
public sealed class NotifyMailPersonalData(IServiceScopeFactory scopes, IOptions<NotifyGuardOptions> options, IEnumerable<INotifyMailHolds> holds)
    : IPersonalDataDeclarations, IPersonalDataExporter, IPersonalDataEraser, IPersonalDataSweeper
{
    public const string Owner = "notify";
    public const string Rule = "mail-log";
    public const int DefaultDays = 180;

    private bool On => options.Value.PersonalData;

    private string Store => options.Value.Store;

    public IReadOnlyList<PersonalDataStore> Stores => On
        ? [
            new PersonalDataStore(Store, Owner,
                new LocalizedText("Messages sent", "الرسائل المرسلة"),
                new LocalizedText(
                    "The mail and messages the site sent: to whom (their account, address and name), what they said, and how their delivery went. Kept for the days its retention rule says.",
                    "البريد والرسائل التي أرسلها الموقع: إلى من (حسابه وعنوانه واسمه)، وما قالته، وكيف جرى إيصالها. تُحفظ للأيام التي تقولها قاعدة الاحتفاظ بها."),
                [Table<MailLogEntry>()], [],
                PersonalDataSubjects.Both, [PersonalDataKinds.Contact, PersonalDataKinds.Content],
                PersonalDataKept.Setting($"guard.retention_periods.{Rule}", DefaultDays),
                [PersonalDataDestinations.Mail, PersonalDataDestinations.Sms, PersonalDataDestinations.WhatsApp, PersonalDataDestinations.Chat, PersonalDataDestinations.Push],
                []),
        ]
        : [];

    public IReadOnlyList<NonPersonalTable> NotPersonal => On ? [new NonPersonalTable(Table<MailSettings>(), "the site's mail server, and the address it sends from")] : [];

    IReadOnlyList<string> IPersonalDataExporter.Stores => On ? [Store] : [];

    IReadOnlyList<string> IPersonalDataEraser.Stores => On ? [Store] : [];

    public IReadOnlyList<RetentionRule> Rules => On
        ? [new RetentionRule(Rule, Store, new LocalizedText("Messages sent", "الرسائل المرسلة"), DefaultDays)]
        : [];

    /// <summary>The messages sent to the person, by their account or one of their addresses.</summary>
    public async Task ExportAsync(IPersonalDataExport export, CancellationToken cancellationToken = default)
    {
        if (!On)
        {
            return;
        }

        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        List<MailLogEntry> rows = await Theirs(db, export.Subject).AsNoTracking().OrderBy(m => m.CreatedAt).ToListAsync(cancellationToken);
        await export.WriteAsync(Store, "messages", PersonalDataRows.Of(rows.Select(m => new JsonObject
        {
            ["id"] = m.Id,
            ["channel"] = m.Channel,
            ["status"] = m.Status,
            ["template"] = m.Template,
            ["address"] = m.Address,
            ["name"] = m.Name,
            ["subject"] = m.Subject,
            ["text"] = m.Text,
            ["createdAt"] = m.CreatedAt,
            ["sentAt"] = m.SentAt,
        })), cancellationToken);
    }

    /// <summary>
    /// Their messages lose who they went to and what they said (waiting ones fail first, so nothing goes to an erased
    /// person), and messages to others that named them read the pseudonym. A one-word name is left, as it may be part of
    /// someone else's. Idempotent: run again, it finds nothing new.
    /// </summary>
    public async Task EraseAsync(PersonalDataErasure erasure, CancellationToken cancellationToken = default)
    {
        if (!On)
        {
            return;
        }

        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        string pseudonym = erasure.Pseudonym;
        IQueryable<MailLogEntry> theirs = Theirs(db, erasure.Subject);
        await theirs.Where(m => m.Status == MailStatus.Queued).ExecuteUpdateAsync(s => s
            .SetProperty(m => m.Status, MailStatus.Failed)
            .SetProperty(m => m.NextAttemptAt, (DateTime?)null)
            .SetProperty(m => m.Error, "Its recipient was erased."), cancellationToken);
        await theirs.ExecuteUpdateAsync(s => s
            .SetProperty(m => m.AccountId, (Guid?)null)
            .SetProperty(m => m.Address, "")
            .SetProperty(m => m.Name, pseudonym)
            .SetProperty(m => m.ReplyTo, (string?)null)
            .SetProperty(m => m.Subject, (string?)null)
            .SetProperty(m => m.Markdown, (string?)null)
            .SetProperty(m => m.Text, "")
            .SetProperty(m => m.Html, ""), cancellationToken);

        foreach (string name in erasure.Names.Where(n => n.Trim().Contains(' ')).OrderByDescending(n => n.Length))
        {
            await db.MailLog.Where(m => (m.Subject != null && m.Subject.Contains(name)) || m.Text.Contains(name)).ExecuteUpdateAsync(s => s
                .SetProperty(m => m.Subject, m => m.Subject!.Replace(name, pseudonym))
                .SetProperty(m => m.Markdown, m => m.Markdown!.Replace(name, pseudonym))
                .SetProperty(m => m.Text, m => m.Text.Replace(name, pseudonym))
                .SetProperty(m => m.Html, m => m.Html.Replace(name, pseudonym)), cancellationToken);
        }
    }

    /// <summary>
    /// Messages older than the period go, but those still waiting and those of anyone under a legal hold (by account or
    /// address), up to <paramref name="batch"/> at a time.
    /// </summary>
    public async Task<int> SweepAsync(string rule, DateTime before, int batch, CancellationToken cancellationToken = default)
    {
        if (!On || rule != Rule)
        {
            return 0;
        }

        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        (IReadOnlyList<Guid> heldAccounts, IReadOnlyList<string> heldAddresses) = holds.LastOrDefault() is { } held
            ? await held.HeldAsync(cancellationToken)
            : ([], []);
        List<Guid> ids = await db.MailLog
            .Where(m => m.CreatedAt < before && m.Status != MailStatus.Queued)
            .Where(m => m.AccountId == null || !heldAccounts.Contains(m.AccountId.Value))
            .Where(m => !heldAddresses.Contains(m.Address.ToLower()))
            .OrderBy(m => m.CreatedAt).Select(m => m.Id).Take(batch).ToListAsync(cancellationToken);
        return ids.Count == 0 ? 0 : await db.MailLog.Where(m => ids.Contains(m.Id)).ExecuteDeleteAsync(cancellationToken);
    }

    /// <summary>The person's messages: to their account, or to one of their addresses (emails as compared, in lower case; phones as typed).</summary>
    private static IQueryable<MailLogEntry> Theirs(INotifyMailDbContext db, PersonalDataSubject subject)
    {
        Guid? id = subject.AccountId;
        List<string> addresses = [.. subject.Emails.Select(e => e.ToLowerInvariant()), .. subject.Phones];
        return db.MailLog.Where(m => m.Direction == MailDirection.Out && ((id != null && m.AccountId == id) || addresses.Contains(m.Address.ToLower())));
    }

    internal string Table<T>()
    {
        using IServiceScope scope = scopes.CreateScope();
        var entity = ((DbContext)scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>()).Model.FindEntityType(typeof(T));
        return entity is null ? typeof(T).Name : $"{entity.GetSchema() ?? "public"}.{entity.GetTableName()}";
    }
}
