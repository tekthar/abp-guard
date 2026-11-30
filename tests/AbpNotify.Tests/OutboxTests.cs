using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MimeKit;
using Volo.Abp;

namespace AbpNotify.Tests;

/// <summary>
/// The outbox (AbpNotify step 6b): a message rendered per recipient and logged before it's delivered; one sent later
/// left to the worker; a secret delivered once and never kept or tried again; a failed delivery tried again after a
/// growing wait, claimed so two servers never send it twice; groups and typed addresses; the package's renderer safe
/// for what people type; the contract only grown; the log read and pruned.
/// </summary>
public sealed class OutboxTests : IAsyncLifetime
{
    private readonly string _pickup = Directory.CreateTempSubdirectory("abp-notify-outbox-").FullName;

    public Task InitializeAsync() => Task.CompletedTask;

    public Task DisposeAsync()
    {
        Directory.Delete(_pickup, recursive: true);
        return Task.CompletedTask;
    }

    private Task<NotifyApp> StartAsync(params (string Key, string? Value)[] settings)
    {
        Dictionary<string, string?> all = new() { ["Mail:PickupFolder"] = _pickup };
        foreach ((string key, string? value) in settings)
        {
            all[key] = value;
        }

        return NotifyApp.StartAsync<MailHost>(all);
    }

    private static Dictionary<string, object?> Model(params (string Key, object? Value)[] values) => values.ToDictionary(v => v.Key, v => v.Value);

    private MimeMessage OnlyMail() => MimeMessage.Load(Assert.Single(Directory.GetFiles(_pickup, "*.eml")));

    [Fact]
    public async Task A_message_is_rendered_for_each_person_and_logged_before_its_delivered()
    {
        await using NotifyApp app = await StartAsync();
        Guid ana = app.People.Add("Ana");
        INotifyMessenger outbox = app.Get<INotifyMessenger>();
        Assert.IsType<NotifyOutbox>(outbox);

        NotifySent sent = await outbox.SendAsync(new NotifyMessage("greet", [NotifyRecipient.Person(ana)], Model(("link", "https://app.example/board")),
            ScopeId: Guid.NewGuid(), SubjectId: Guid.NewGuid(), SubjectKey: "PAY-1", Source: "test"), default);

        Assert.Equal((1, 0, 0, 0), (sent.Sent, sent.Retrying, sent.Failed, sent.Unreachable));
        MimeMessage mail = OnlyMail();
        Assert.Equal("Hello Ana", mail.Subject);
        Assert.Contains("<strong>Ana</strong>", mail.HtmlBody);
        Assert.Contains("href=\"https://app.example/board\"", mail.HtmlBody);
        MailLogEntry logged = await app.RunAsync(db => db.MailLog.SingleAsync());
        Assert.Equal((MailStatus.Sent, "ana@example.com", "PAY-1", "greet", 1), (logged.Status, logged.Address, logged.SubjectKey, logged.Template, logged.Attempts));
        Assert.Equal(mail.MessageId, logged.MessageId.Trim('<', '>'));
    }

    [Fact]
    public async Task One_sent_later_waits_for_the_worker()
    {
        await using NotifyApp app = await StartAsync();
        Guid ana = app.People.Add("Ana");

        NotifySent later = await app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("greet", [NotifyRecipient.Person(ana)], Model(), Later: true), default);

        Assert.Equal((0, 1), (later.Sent, later.Retrying));
        Assert.Empty(Directory.GetFiles(_pickup, "*.eml"));
        Assert.Equal(1, await app.Get<NotifyOutbox>().SweepAsync(50, default));
        OnlyMail();
        Assert.Equal(MailStatus.Sent, (await app.RunAsync(db => db.MailLog.SingleAsync())).Status);
    }

    [Fact]
    public async Task A_secret_is_delivered_once_and_neither_kept_nor_tried_again()
    {
        await using NotifyApp app = await StartAsync();
        NotifyOutbox outbox = app.Get<NotifyOutbox>();

        // The host's kind says it's a secret (the marketplace's address code), even sent later.
        await outbox.SendAsync(new NotifyMessage("address-code", [NotifyRecipient.Address("owner@biz.example")], Model(("code", "482915")), Later: true), default);

        Assert.Contains("482915", OnlyMail().TextBody);
        MailLogEntry kept = await app.RunAsync(db => db.MailLog.SingleAsync());
        Assert.DoesNotContain("482915", $"{kept.Subject} {kept.Markdown} {kept.Text} {kept.Html}");
        Assert.Equal((MailStatus.Sent, 1, null as DateTime?), (kept.Status, kept.MaxAttempts, kept.NextAttemptAt));
        Assert.True(outbox.IsSecret(kept));

        // A message saying it's a secret, delivery failing: never tried again, as the retry would send the placeholder.
        app.Get<Flaky>().FailNext = 1;
        await outbox.SendAsync(new NotifyMessage("ping", [NotifyRecipient.Address("+966500000000")], Model(("n", "1")), Channel: "flaky") { Secret = true }, default);
        MailLogEntry failed = await app.RunAsync(db => db.MailLog.SingleAsync(e => e.Channel == "flaky"));
        Assert.Equal((MailStatus.Failed, null as DateTime?), (failed.Status, failed.NextAttemptAt));
        await Assert.ThrowsAsync<UserFriendlyException>(() => outbox.RetryAsync(failed.Id, default));
    }

    [Fact]
    public async Task A_failed_delivery_waits_longer_each_time_and_is_claimed_so_two_servers_never_send_it_twice()
    {
        await using NotifyApp app = await StartAsync();
        NotifyOutbox outbox = app.Get<NotifyOutbox>();
        Flaky flaky = app.Get<Flaky>();
        flaky.FailNext = 1;

        NotifySent first = await outbox.SendAsync(new NotifyMessage("ping", [NotifyRecipient.Address("+966500000001")], Model(("n", "2")), Channel: "flaky"), default);
        Assert.Equal((0, 1), (first.Sent, first.Retrying));
        MailLogEntry waiting = await app.RunAsync(db => db.MailLog.SingleAsync());
        Assert.InRange(waiting.NextAttemptAt!.Value, DateTime.UtcNow.AddSeconds(50), DateTime.UtcNow.AddSeconds(70));

        // Due now: two sweeps at once (two servers) deliver it once.
        await app.RunAsync(async db => await db.MailLog.ExecuteUpdateAsync(u => u.SetProperty(e => e.NextAttemptAt, DateTime.UtcNow.AddSeconds(-1))));
        int[] done = await Task.WhenAll(outbox.SweepAsync(50, default), outbox.SweepAsync(50, default));
        Assert.Equal(1, done.Sum());
        Assert.Single(flaky.Delivered);
        Assert.Equal((MailStatus.Sent, 2), await app.RunAsync(async db => (await db.MailLog.SingleAsync()) is var e ? (e.Status, e.Attempts) : default));
    }

    [Fact]
    public async Task Groups_are_their_members_once_each_and_an_address_must_be_the_channels()
    {
        await using NotifyApp app = await StartAsync();
        Guid ana = app.People.Add("Ana"), dev = app.People.Add("Dev");
        Guid team = Guid.NewGuid();
        app.Get<Groups>().Members[team] = [ana, dev];

        NotifySent sent = await app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("greet",
            [NotifyRecipient.Group(team), NotifyRecipient.Person(ana), NotifyRecipient.Address("ana@example.com")], Model()), default);
        Assert.Equal(2, sent.Sent);

        await Assert.ThrowsAsync<UserFriendlyException>(() =>
            app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("greet", [NotifyRecipient.Address("+966500000000")], Model()), default));
        await Assert.ThrowsAsync<UserFriendlyException>(() =>
            app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("nothing-like-it", [NotifyRecipient.Person(ana)], Model()), default));
    }

    [Fact]
    public async Task The_packages_renderer_keeps_what_people_type_as_text_and_links_only_to_the_web_and_mail()
    {
        await using NotifyApp app = await StartAsync();
        INotifyTemplates templates = app.Get<INotifyTemplates>();

        NotifyRendered script = await templates.RenderAsync("greet", null, "en", "UTC",
            Model(("recipient", new Dictionary<string, object?> { ["name"] = "<script>alert(1)</script>" }), ("link", "javascript:alert(1)")), default);
        Assert.DoesNotContain("<script", script.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;", script.Html);
        Assert.DoesNotContain("javascript:", script.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("the board", script.Html); // the link's words stay
        Assert.DoesNotContain("javascript:", script.Text, StringComparison.OrdinalIgnoreCase);

        NotifyRendered mail = await templates.RenderAsync("greet", null, "en", "UTC", Model(("link", "mailto:help@app.example")), default);
        Assert.Contains("href=\"mailto:help@app.example\"", mail.Html);
        // The plain text can be followed: a link's address after its words, no Markdown marks.
        NotifyRendered web = await templates.RenderAsync("greet", null, "en", "UTC",
            Model(("link", "https://app.example/board"), ("recipient", new Dictionary<string, object?> { ["name"] = "Ana" })), default);
        Assert.Equal("Hello Ana, see the board (https://app.example/board).", web.Text);

        NotifyRendered arabic = await templates.RenderAsync("greet", null, "ar-SA", "UTC", Model(("recipient", new Dictionary<string, object?> { ["name"] = "سارة" })), default);
        Assert.Equal(("ar", "مرحبًا سارة"), (arabic.Language, arabic.Subject));
        Assert.Equal("en", (await templates.RenderAsync("address-code", null, "ar", "UTC", Model(("code", "1")), default)).Language);
    }

    [Fact]
    public void The_message_contract_only_grew()
    {
        // A channel or a sender built against 0.10.0's contract keeps working: the positional shape is unchanged, and
        // what's new has defaults.
        Assert.Equal(["Template", "To", "Model", "Channel", "ScopeId", "SubjectId", "SubjectKey", "Source", "Later"],
            typeof(NotifyMessage).GetConstructors().Single(c => c.GetParameters().Length > 1).GetParameters().Select(p => p.Name));
        Assert.Equal(["Kind", "Value", "Name"], typeof(NotifyRecipient).GetConstructors().Single(c => c.GetParameters().Length > 1).GetParameters().Select(p => p.Name));
        NotifyMessage plain = new("t", [], new Dictionary<string, object?>());
        Assert.Equal((true, false, false, null as string, null as string), (plain.Retry, plain.Secret, plain.TagReplyTo, plain.Language, plain.Thread));
    }

    [Fact]
    public async Task A_time_is_written_in_the_recipients_time_zone()
    {
        await using NotifyApp app = await StartAsync();
        DateTime when = new(2026, 10, 9, 5, 0, 0, DateTimeKind.Utc);
        NotifySent sent = await app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("due", [NotifyRecipient.Address("dev@example.com", "Dev")],
            Model(("when", when))) { TimeZone = "Asia/Riyadh" }, default);
        MailLogDto logged = (await app.Get<NotifyMailLog>().GetAsync(Assert.Single(sent.Messages), default))!;
        Assert.Contains("Due 2026-10-09 08:00.", logged.Text);

        // A zone the server doesn't know writes it in UTC.
        sent = await app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("due", [NotifyRecipient.Address("dev@example.com", "Dev")],
            Model(("when", when))) { TimeZone = "Nowhere/Unknown" }, default);
        Assert.Contains("Due 2026-10-09 05:00.", (await app.Get<NotifyMailLog>().GetAsync(Assert.Single(sent.Messages), default))!.Text);
    }

    [Fact]
    public async Task The_log_is_read_newest_first_and_kept_its_days()
    {
        await using NotifyApp app = await StartAsync(("Mail:KeepDays", "30"));
        Guid ana = app.People.Add("Ana");
        Guid record = Guid.NewGuid();
        await app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("greet", [NotifyRecipient.Person(ana)], Model(), SubjectId: record, SubjectKey: "PAY-7"), default);
        await app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("greet", [NotifyRecipient.Address("dev@example.com", "Dev")], Model()), default);
        NotifyMailLog log = app.Get<NotifyMailLog>();

        Assert.Equal(2, (await log.ListAsync(null, null, 0, 50, default)).Total);
        Assert.Equal("dev@example.com", Assert.Single((await log.ListAsync(MailStatus.Sent, "DEV", 0, 50, default)).Items).Address);
        Assert.Equal("PAY-7", Assert.Single((await log.ListAsync(null, "pay-7", 0, 50, default)).Items).SubjectKey);
        Assert.Equal("ana@example.com", Assert.Single(await log.ForSubjectAsync(record, default)).Address);

        await app.RunAsync(async db => await db.MailLog.Where(e => e.Address == "dev@example.com").ExecuteUpdateAsync(u => u.SetProperty(e => e.CreatedAt, DateTime.UtcNow.AddDays(-31))));
        NotifyOutboxWorker worker = (NotifyOutboxWorker)app.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().Single(s => s is NotifyOutboxWorker);
        Assert.Equal(1, await app.RunAsync(db => worker.PruneAsync(db, [], default)));
    }
}

/// <summary>A channel that fails the next <see cref="FailNext"/> deliveries, then keeps what it delivers.</summary>
public sealed class Flaky : INotifyChannel
{
    public int FailNext { get; set; }

    /// <summary>What a failure says: a transport may quote what it was sending.</summary>
    public string FailWith { get; set; } = "The line is busy.";

    public ConcurrentQueue<NotifyDelivery> Delivered { get; } = new();

    public string Key => "flaky";

    public IReadOnlyList<string> Kinds => [NotifyTemplateKinds.Message];

    public Task<bool> ReadyAsync(CancellationToken cancellationToken) => Task.FromResult(true);

    public bool IsAddress(string address) => address.StartsWith('+');

    public Task<string?> AddressAsync(NotifyPerson person, CancellationToken cancellationToken) => Task.FromResult<string?>(null);

    public Task DeliverAsync(NotifyDelivery delivery, CancellationToken cancellationToken)
    {
        if (FailNext > 0)
        {
            FailNext--;
            throw new InvalidOperationException(FailWith);
        }

        Delivered.Enqueue(delivery);
        return Task.CompletedTask;
    }
}

/// <summary>The application's groups, as the tests set them.</summary>
public sealed class Groups : INotifyGroups
{
    public ConcurrentDictionary<Guid, IReadOnlyList<Guid>> Members { get; } = new();

    public Task<IReadOnlyList<Guid>> MembersAsync(Guid groupId, CancellationToken cancellationToken) =>
        Task.FromResult(Members.TryGetValue(groupId, out IReadOnlyList<Guid>? members) ? members : []);
}
