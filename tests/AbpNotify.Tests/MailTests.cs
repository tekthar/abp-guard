using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MimeKit;
using Volo.Abp;
using Volo.Abp.Modularity;

namespace AbpNotify.Tests;

/// <summary>
/// Mail's settings and sending (AbpNotify step 6a): a new password only through the application's step-up, kept under
/// its purpose; the server's switch; settings from configuration, shown and never saved; the pickup folder, one .eml per
/// message with what it says in the plain text; the email channel; and the tables under the names a table made before
/// keeps.
/// </summary>
public sealed class MailTests : IAsyncLifetime
{
    private readonly string _pickup = Directory.CreateTempSubdirectory("abp-notify-mail-").FullName;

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

    private static MailSettingsInput Smtp(string? password = null) =>
        new(true, "smtp.example.test", 587, MailSecurity.StartTls, "notifier", password, FromAddress: "notify@example.test", FromName: "Example");

    [Fact]
    public async Task A_new_password_is_refused_without_the_applications_step_up()
    {
        await using NotifyApp app = await StartAsync();
        MailSender sender = app.Get<MailSender>();

        UserFriendlyException refused = await Assert.ThrowsAsync<UserFriendlyException>(() => sender.SaveAsync(Smtp("s3cret"), default));
        Assert.Equal(NotifyMailErrors.NoStepUp, refused.Code);

        // Without a new password, the rest saves.
        MailSettingsDto saved = await sender.SaveAsync(Smtp(), default);
        Assert.Equal((true, "smtp.example.test", false, MailModes.Smtp), (saved.Enabled, saved.Host, saved.HasPassword, saved.Mode));
    }

    [Fact]
    public async Task A_new_password_takes_the_step_up_and_is_kept_under_the_applications_purpose()
    {
        await using NotifyApp app = await StartAsync(("Test:StepUp", "refuse"));
        await Assert.ThrowsAsync<UserFriendlyException>(() => app.Get<MailSender>().SaveAsync(Smtp("s3cret"), default));

        await using NotifyApp stepped = await StartAsync(("Test:StepUp", "yes"));
        MailSettingsDto saved = await stepped.Get<MailSender>().SaveAsync(Smtp("s3cret"), default);
        Assert.True(saved.HasPassword);

        string kept = await stepped.RunAsync(async db => (await db.MailSettings.SingleAsync()).ProtectedPassword!);
        Assert.NotEqual("s3cret", kept);
        Assert.Equal("s3cret", stepped.Get<IDataProtectionProvider>().CreateProtector(MailHost.Purpose).Unprotect(kept));
    }

    [Fact]
    public async Task A_step_up_that_sends_through_the_outbox_doesnt_loop_back_into_the_sender()
    {
        await using NotifyApp app = await StartAsync(("Test:StepUp", "messenger"));
        Assert.NotNull(app.Get<INotifyMessenger>());
        MailSettingsDto saved = await app.Get<MailSender>().SaveAsync(Smtp("s3cret"), default);
        Assert.True(saved.HasPassword);
    }

    [Fact]
    public async Task The_pickup_folder_keeps_one_eml_per_message_with_what_it_says_in_the_plain_text()
    {
        await using NotifyApp app = await StartAsync();
        MailSender sender = app.Get<MailSender>();
        Assert.Equal(MailModes.Pickup, await sender.ModeAsync());

        await sender.SendAsync(new NotifyMailMessage("ana@example.test", "Ana", "Your code", "Your code is 482915.", "<p>Your code is 482915.</p>",
            "<m1@example.test>", "answers@example.test", "<thread@example.test>"));

        string file = Assert.Single(Directory.GetFiles(_pickup, "*.eml"));
        MimeMessage mail = await MimeMessage.LoadAsync(file);
        Assert.Contains("482915", mail.TextBody);
        Assert.Equal(("Your code", "ana@example.test", "answers@example.test"), (mail.Subject, mail.To.Mailboxes.Single().Address, mail.ReplyTo.Mailboxes.Single().Address));
        Assert.Equal(("auto-generated", "<thread@example.test>"), (mail.Headers["Auto-Submitted"], "<" + mail.InReplyTo + ">"));
        Assert.Equal(("this server", "notify@localhost"), (mail.From.Mailboxes.Single().Name, mail.From.Mailboxes.Single().Address)); // the options' defaults
    }

    [Fact]
    public async Task The_servers_switch_keeps_smtp_off_whatever_is_saved()
    {
        await using NotifyApp app = await StartAsync(("Mail:Disabled", "true"), ("Mail:PickupFolder", null));
        MailSender sender = app.Get<MailSender>();
        MailSettingsDto saved = await sender.SaveAsync(Smtp(), default);

        Assert.Equal((MailModes.Off, true), (saved.Mode, saved.DisabledByServer));
        UserFriendlyException off = await Assert.ThrowsAsync<UserFriendlyException>(() => sender.SendAsync(new NotifyMailMessage("ana@example.test", null, "Hi", "Hi", "Hi")));
        Assert.Contains("Mail:Disabled", off.Message);
        Assert.False(await app.Get<EmailChannel>().ReadyAsync(default));
    }

    [Fact]
    public async Task Settings_kept_in_configuration_are_shown_and_never_saved()
    {
        await using NotifyApp app = await StartAsync(("Test:SettingsInConfiguration", "true"), ("Mail:Smtp:Host", "smtp.config.test"),
            ("Mail:Smtp:FromAddress", "site@config.test"), ("Mail:Smtp:Password", "from-the-vault"), ("Mail:PickupFolder", null));
        MailSender sender = app.Get<MailSender>();

        MailSettingsDto shown = await sender.GetAsync(default);
        Assert.Equal((true, true, "smtp.config.test", "site@config.test", true, MailModes.Smtp), (shown.ReadOnly, shown.Enabled, shown.Host, shown.FromAddress, shown.HasPassword, shown.Mode));
        await Assert.ThrowsAsync<UserFriendlyException>(() => sender.SaveAsync(Smtp(), default));
        Assert.Equal("config.test", await sender.DomainAsync());
    }

    [Fact]
    public async Task The_email_channel_finds_peoples_mail_and_sends_through_the_sender()
    {
        await using NotifyApp app = await StartAsync();
        EmailChannel channel = app.Get<EmailChannel>();

        Assert.Equal(("email", true, false), (channel.Key, channel.IsAddress("ana@example.test"), channel.IsAddress("+966500000000")));
        Assert.Equal("ana@example.test", await channel.AddressAsync(new NotifyPerson(Guid.NewGuid(), "Ana", "ana@example.test", "en", null), default));
        Assert.Contains(app.Services.GetServices<INotifyChannel>(), c => c is EmailChannel);

        await channel.DeliverAsync(new NotifyDelivery(Guid.NewGuid(), "ana@example.test", "Ana", "Status", "**moved**", "moved", "<b>moved</b>", "en", "<m2@example.test>"), default);
        Assert.Single(Directory.GetFiles(_pickup, "*.eml"));
    }

    [Fact]
    public async Task The_tables_keep_the_names_a_table_made_before_has()
    {
        await using NotifyApp app = await StartAsync();
        await app.RunAsync(async db =>
        {
            var log = db.Model.FindEntityType(typeof(MailLogEntry))!;
            Assert.Equal(("mail_log", "told"), (log.GetTableName(), log.GetSchema()));
            Assert.Equal(["ProjectId", "RecordId", "RecordKey"],
                new[] { nameof(MailLogEntry.ScopeId), nameof(MailLogEntry.SubjectId), nameof(MailLogEntry.SubjectKey) }.Select(p => log.FindProperty(p)!.GetColumnName()));
            Assert.Equal("mail_settings", db.Model.FindEntityType(typeof(MailSettings))!.GetTableName());
            Assert.Empty(await db.MailLog.ToListAsync());
            return true;
        });
    }
}

/// <summary>
/// The application with mail: its purpose for the password, and a step-up when <c>Test:StepUp</c> says (<c>yes</c>
/// passes, <c>refuse</c> throws, none: no step-up registered); its settings in configuration when
/// <c>Test:SettingsInConfiguration</c> says.
/// </summary>
[DependsOn(typeof(NotifyHost))]
public sealed class MailHost : AbpModule
{
    public const string Purpose = "Example.Mail.Smtp";

    public override void ConfigureServices(ServiceConfigurationContext context)
    {
        IConfiguration configuration = context.Services.GetConfiguration();
        context.Services.AddNotifyMail(o =>
        {
            o.PasswordPurpose = Purpose;
            o.SettingsInConfiguration = configuration["Test:SettingsInConfiguration"] == "true";
        });
        if (configuration["Test:StepUp"] == "messenger")
        {
            // As an application's step-up may be: one that sends a code through the outbox, which takes the sender.
            context.Services.AddTransient<INotifyMailStepUp, MessengerStepUp>();
        }
        else if (configuration["Test:StepUp"] is { } stepUp)
        {
            context.Services.AddSingleton<INotifyMailStepUp>(new StepUp(stepUp == "yes"));
        }

        // The real email channel only: the notices' tests' stand-in goes.
        context.Services.RemoveAll(d => d.ServiceType == typeof(INotifyChannel) && d.ImplementationType == typeof(Mail));
        context.Services.AddSingleton<Flaky>();
        context.Services.AddSingleton<INotifyChannel>(sp => sp.GetRequiredService<Flaky>());
        context.Services.AddSingleton<Groups>();
        context.Services.AddSingleton<INotifyGroups>(sp => sp.GetRequiredService<Groups>());
        context.Services.Configure<NotifyTemplateOptions>(o => o
            .Add(new NotifyTemplate("greet", NotifyTemplateKinds.Email, new Dictionary<string, NotifyTemplateText>
            {
                ["en"] = new("Hello {{ recipient.name }}", "Hello **{{ recipient.name }}**, see [the board]({{ link }})."),
                ["ar"] = new("مرحبًا {{ recipient.name }}", "مرحبًا **{{ recipient.name }}**."),
            }))
            .Add(new NotifyTemplate("address-code", NotifyTemplateKinds.Email, new Dictionary<string, NotifyTemplateText>
            {
                ["en"] = new("Your code", "Your code is {{ code }}."),
            }, Secret: true))
            .Add(new NotifyTemplate("ping", NotifyTemplateKinds.Message, new Dictionary<string, NotifyTemplateText> { ["en"] = new(null, "Ping {{ n }}") }))
            .Add(new NotifyTemplate("due", NotifyTemplateKinds.Email, new Dictionary<string, NotifyTemplateText> { ["en"] = new("Due", "Due {{ when }}.") })));
    }

    private sealed class MessengerStepUp(INotifyMessenger messenger) : INotifyMailStepUp
    {
        public Task EnsureAsync(CancellationToken cancellationToken) => messenger.HasTemplate("greet") ? Task.CompletedTask : throw new UserFriendlyException("No.");
    }

    private sealed class StepUp(bool passes) : INotifyMailStepUp
    {
        public Task EnsureAsync(CancellationToken cancellationToken) =>
            passes ? Task.CompletedTask : throw new UserFriendlyException("Step up first.");
    }
}
