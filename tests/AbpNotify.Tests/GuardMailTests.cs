using AbpGuard;
using AbpNotify.Guard;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using MimeKit;
using Volo.Abp;
using Volo.Abp.Modularity;

namespace AbpNotify.Tests;

/// <summary>
/// AbpNotify.Guard (step 6c): Guard's mail through the outbox, a link or a code a secret delivered at once and kept
/// nowhere, a failure that quotes it kept nowhere either; reach and methods from what delivers now; Guard's texts in the
/// person's language, the region-less one, else English; the application's own wording first; and the log in Guard's
/// data map: exported and erased by account and by address, swept past its period but for people under a legal hold.
/// </summary>
public sealed class GuardMailTests : IAsyncLifetime
{
    private readonly string _pickup = Directory.CreateTempSubdirectory("abp-notify-guard-").FullName;

    public Task InitializeAsync() => Task.CompletedTask;

    public Task DisposeAsync()
    {
        Directory.Delete(_pickup, recursive: true);
        return Task.CompletedTask;
    }

    private Task<NotifyApp> StartAsync(bool personalData = true) =>
        NotifyApp.StartAsync<GuardMailHost>(new() { ["Mail:PickupFolder"] = _pickup, ["Test:GuardPersonalData"] = personalData ? "true" : "false" });

    private static Dictionary<string, object?> Link(string link) => new() { ["link"] = link, ["minutes"] = 30, ["code"] = "482915" };

    [Fact]
    public async Task A_password_reset_goes_through_the_outbox_as_a_secret()
    {
        await using NotifyApp app = await StartAsync();
        IGuardMessenger messenger = app.Get<NotifyGuardMessenger>();

        GuardSendResult sent = await messenger.SendAsync(new GuardMessage(GuardMessageKinds.PasswordReset, null, "ana@example.test", "Ana",
            Link("https://app.example/reset?token=s3cr3t-t0ken"), "en", "guard.password-reset"), default);

        Assert.Equal((1, 0), (sent.Sent, sent.Unreachable));
        MimeMessage mail = MimeMessage.Load(Assert.Single(Directory.GetFiles(_pickup, "*.eml")));
        Assert.Contains("s3cr3t-t0ken", mail.TextBody);
        MailLogEntry kept = await app.RunAsync(db => db.MailLog.SingleAsync());
        Assert.DoesNotContain("s3cr3t-t0ken", $"{kept.Subject} {kept.Markdown} {kept.Text} {kept.Html}");
        Assert.Equal((1, GuardMessageKinds.PasswordReset), (kept.MaxAttempts, kept.Template));
    }

    [Fact]
    public async Task A_code_goes_at_once_to_a_verified_channel_and_a_failure_that_quotes_it_keeps_nothing()
    {
        await using NotifyApp app = await StartAsync();
        Guid ana = app.People.Add("Ana");
        await app.Get<INotifyAddresses>().RememberAsync(ana, Sms.ChannelKey, "+966500000001");
        NotifyGuardMessenger messenger = app.Get<NotifyGuardMessenger>();

        IReadOnlyList<GuardChannel> reach = await messenger.ReachAsync(ana, "ana@example.com", default);
        Assert.Equal(["email", "sms"], reach.Select(r => r.Method).Order());
        IReadOnlyList<GuardMethod> methods = await messenger.MethodsAsync(default);
        Assert.Equal("email", methods[0].Method);
        Assert.Contains(methods, m => m is { Method: "sms", Name: "SMS", Ready: true });

        GuardSendResult code = await messenger.SendAsync(new GuardMessage(GuardMessageKinds.SecondFactorCodeMessage, ana, null, null, Link(""), "en", "sign-in",
            Sms.ChannelKey), default);
        Assert.Equal(1, code.Sent);
        Assert.Equal(MailStatus.Sent, (await app.RunAsync(db => db.MailLog.SingleAsync(m => m.Channel == Sms.ChannelKey))).Status);

        // A transport quoting the code: neither the log nor the message's error keeps it, and it's not tried again.
        Flaky flaky = app.Get<Flaky>();
        (flaky.FailNext, flaky.FailWith) = (1, "Refused: 'Your code is 482915'");
        NotifySent failed = await app.Get<INotifyMessenger>().SendAsync(new NotifyMessage(GuardMessageKinds.SecondFactorCodeMessage,
            [NotifyRecipient.Address("+966500000002")], Link(""), "flaky") { Secret = true }, default);
        Assert.Equal((0, 1), (failed.Sent, failed.Failed));
        MailLogEntry entry = await app.RunAsync(db => db.MailLog.SingleAsync(m => m.Channel == "flaky"));
        Assert.DoesNotContain("482915", entry.Error);
        Assert.Contains(nameof(InvalidOperationException), entry.Error);
    }

    [Fact]
    public async Task Guards_texts_come_in_the_persons_language_the_region_less_one_else_english_and_the_applications_wording_first()
    {
        await using NotifyApp app = await StartAsync();
        NotifyTemplateOptions templates = app.Get<IOptions<NotifyTemplateOptions>>().Value;
        Assert.True(templates.Templates[GuardMessageKinds.PasswordReset].Secret);
        Assert.False(templates.Templates[GuardMessageKinds.AddressChanged].Secret);
        Assert.Equal("Reworded by the application", templates.Templates[GuardMessageKinds.Invitation].Texts["en"].Subject);

        INotifyTemplates renderer = app.Get<INotifyTemplates>();
        NotifyRendered arabic = await renderer.RenderAsync(GuardMessageKinds.PasswordReset, null, "ar-SA", "UTC", Link("https://app.example/r"), default);
        NotifyRendered english = await renderer.RenderAsync(GuardMessageKinds.PasswordReset, null, "fr", "UTC", Link("https://app.example/r"), default);
        Assert.Equal(("ar", "en"), (arabic.Language, english.Language));
    }

    [Fact]
    public async Task The_log_is_in_guards_data_map_exported_and_erased_by_account_and_by_address()
    {
        await using NotifyApp app = await StartAsync();
        Guid ana = app.People.Add("Ana");
        INotifyMessenger outbox = app.Get<INotifyMessenger>();
        await outbox.SendAsync(new NotifyMessage("greet", [NotifyRecipient.Person(ana)], new Dictionary<string, object?>()), default);
        await outbox.SendAsync(new NotifyMessage("greet", [NotifyRecipient.Address("guest@outside.test", "Guest")], new Dictionary<string, object?>()), default);
        NotifyMailPersonalData data = app.Get<NotifyMailPersonalData>();

        PersonalDataStore store = Assert.Single(data.Stores);
        Assert.Equal(("notify.mail-log", "told.mail_log"), (store.Key, Assert.Single(store.Tables)));
        Assert.Equal("told.mail_settings", Assert.Single(data.NotPersonal).Table);

        Export byAccount = new(new PersonalDataSubject(ana, [], []));
        await data.ExportAsync(byAccount, default);
        Assert.Equal("ana@example.com", Assert.Single(byAccount.Rows["notify.mail-log/messages"])["address"]!.GetValue<string>());
        Export byAddress = new(PersonalDataSubject.Outside("GUEST@outside.test", null));
        await data.ExportAsync(byAddress, default);
        Assert.Single(byAddress.Rows["notify.mail-log/messages"]);

        await data.EraseAsync(new PersonalDataErasure(PersonalDataSubject.Outside("guest@outside.test", null), ["Guest"], "Former person 1"), default);
        MailLogEntry erased = await app.RunAsync(db => db.MailLog.SingleAsync(m => m.Name == "Former person 1"));
        Assert.Equal(("", "", null as Guid?), (erased.Address, erased.Text, erased.AccountId));
        Assert.Equal("ana@example.com", (await app.RunAsync(db => db.MailLog.SingleAsync(m => m.AccountId == ana))).Address);
    }

    [Fact]
    public async Task A_sweep_removes_whats_past_its_period_but_the_messages_of_someone_under_a_legal_hold()
    {
        await using NotifyApp app = await StartAsync();
        Guid ana = app.People.Add("Ana"), dev = app.People.Add("Dev");
        await app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("greet", [NotifyRecipient.Person(ana), NotifyRecipient.Person(dev),
            NotifyRecipient.Address("held@outside.test")], new Dictionary<string, object?>()), default);
        await app.RunAsync(async db => await db.MailLog.ExecuteUpdateAsync(u => u.SetProperty(m => m.CreatedAt, DateTime.UtcNow.AddDays(-200))));
        app.Get<Holds>().Set([dev], ["held@outside.test"]);
        NotifyMailPersonalData data = app.Get<NotifyMailPersonalData>();

        Assert.Equal(NotifyMailPersonalData.Rule, Assert.Single(data.Rules).Key);
        Assert.Equal(1, await data.SweepAsync(NotifyMailPersonalData.Rule, DateTime.UtcNow.AddDays(-180), 100, default));
        Assert.Equal(["dev@example.com", "held@outside.test"], await app.RunAsync(async db => await db.MailLog.Select(m => m.Address).OrderBy(a => a).ToListAsync()));
        Assert.Equal(0, await data.SweepAsync("someone-elses", DateTime.UtcNow, 100, default));
    }

    [Fact]
    public async Task The_workers_prune_stands_down_while_guard_sweeps_the_log_and_otherwise_spares_legal_holds()
    {
        await using NotifyApp swept = await StartAsync();
        Assert.False(swept.Get<IOptions<NotifyMailOptions>>().Value.PruneLog);

        await using NotifyApp app = await StartAsync(personalData: false);
        Assert.True(app.Get<IOptions<NotifyMailOptions>>().Value.PruneLog);
        Guid ana = app.People.Add("Ana"), dev = app.People.Add("Dev");
        await app.Get<INotifyMessenger>().SendAsync(new NotifyMessage("greet", [NotifyRecipient.Person(ana), NotifyRecipient.Person(dev),
            NotifyRecipient.Address("Held@Outside.test")], new Dictionary<string, object?>()), default);
        await app.RunAsync(async db => await db.MailLog.ExecuteUpdateAsync(u => u.SetProperty(m => m.CreatedAt, DateTime.UtcNow.AddDays(-200))));
        app.Get<Holds>().Set([dev], ["held@outside.test"]);

        NotifyOutboxWorker worker = (NotifyOutboxWorker)app.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().Single(s => s is NotifyOutboxWorker);
        Assert.Equal(1, await app.RunAsync(db => worker.PruneAsync(db, app.Services.GetServices<INotifyMailHolds>(), default)));
        Assert.Equal(["dev@example.com", "Held@Outside.test"], await app.RunAsync(async db => await db.MailLog.Select(m => m.Address).OrderBy(a => a).ToListAsync()));
    }

    [Fact]
    public async Task An_application_that_keeps_its_own_declares_nothing_here()
    {
        await using NotifyApp app = await StartAsync();
        NotifyMailPersonalData off = new(app.Get<IServiceScopeFactory>(), Options.Create(new NotifyGuardOptions { PersonalData = false }), []);
        Assert.Empty(off.Stores);
        Assert.Empty(off.Rules);
        Assert.Empty(((IPersonalDataEraser)off).Stores);
    }

    /// <summary>An export as Guard runs one: the rows each store writes.</summary>
    private sealed class Export(PersonalDataSubject subject) : IPersonalDataExport
    {
        public Dictionary<string, List<System.Text.Json.Nodes.JsonObject>> Rows { get; } = [];

        public PersonalDataSubject Subject => subject;

        public string RequestedBy => "self";

        public string Language => "en";

        public bool Files => false;

        public async Task WriteAsync(string store, string name, IAsyncEnumerable<System.Text.Json.Nodes.JsonObject> rows, CancellationToken cancellationToken = default)
        {
            List<System.Text.Json.Nodes.JsonObject> kept = [];
            await foreach (System.Text.Json.Nodes.JsonObject row in rows.WithCancellation(cancellationToken))
            {
                kept.Add(row);
            }

            Rows[$"{store}/{name}"] = kept;
        }

        public Task WriteFileAsync(string store, string name, Stream content, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}

/// <summary>
/// The application with mail and Guard's messages through it, without starting Guard itself: Guard's texts (one
/// reworded by the application), the messenger, the log's personal data, and legal holds as the tests set them.
/// </summary>
[DependsOn(typeof(MailHost))]
public sealed class GuardMailHost : AbpModule
{
    public override void ConfigureServices(ServiceConfigurationContext context)
    {
        context.Services.AddOptions<GuardOptions>();
        string personalData = context.Services.GetConfiguration()["Test:GuardPersonalData"] ?? "true";
        context.Services.Configure<NotifyGuardOptions>(o => o.PersonalData = personalData == "true");
        context.Services.AddTransient<IConfigureOptions<NotifyTemplateOptions>, GuardTemplatesInOutbox>();
        context.Services.AddTransient<IPostConfigureOptions<NotifyMailOptions>, GuardSweepsTheLog>();
        context.Services.Configure<NotifyTemplateOptions>(o => o.Add(new NotifyTemplate(GuardMessageKinds.Invitation, NotifyTemplateKinds.Email,
            new Dictionary<string, NotifyTemplateText> { ["en"] = new("Reworded by the application", "Join us: {{ link }}") })));
        context.Services.AddTransient<NotifyGuardMessenger>();
        context.Services.AddSingleton<Holds>();
        context.Services.TryAddSingleton<INotifyMailHolds>(sp => sp.GetRequiredService<Holds>());
        context.Services.AddTransient<NotifyMailPersonalData>();
    }
}

/// <summary>Legal holds, as the tests set them.</summary>
public sealed class Holds : INotifyMailHolds
{
    private (IReadOnlyList<Guid>, IReadOnlyList<string>) _held = ([], []);

    public void Set(IReadOnlyList<Guid> accounts, IReadOnlyList<string> addresses) => _held = (accounts, addresses);

    public Task<(IReadOnlyList<Guid> Accounts, IReadOnlyList<string> Addresses)> HeldAsync(CancellationToken cancellationToken) => Task.FromResult(_held);
}
