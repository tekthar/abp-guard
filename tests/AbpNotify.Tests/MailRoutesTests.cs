using System.Globalization;
using Volo.Abp;
using Volo.Abp.Domain.Entities;

namespace AbpNotify.Tests;

/// <summary>
/// Mail's routes (AbpNotify step 6d, <c>api/notify/mail</c>): each asks the application's rights first; the test message
/// goes once through the outbox, in the caller's language, and comes back as logged; the log lists, shows and retries;
/// and a server without the package's mail answers 404 rather than failing.
/// </summary>
public sealed class MailRoutesTests : IAsyncLifetime
{
    private readonly string _pickup = Directory.CreateTempSubdirectory("abp-notify-routes-").FullName;

    public Task InitializeAsync() => Task.CompletedTask;

    public Task DisposeAsync()
    {
        Directory.Delete(_pickup, recursive: true);
        return Task.CompletedTask;
    }

    private Task<NotifyApp> StartAsync() => NotifyApp.StartAsync<MailHost>(new() { ["Mail:PickupFolder"] = _pickup });

    private static NotifyMailController Routes(NotifyApp app, bool allowed = true) => new(app.Services, new Rights(allowed));

    private sealed class Rights(bool allowed) : INotifyRights
    {
        public int Asked { get; private set; }

        public Task EnsureMayManageAsync(Guid? scopeId, CancellationToken cancellationToken)
        {
            Asked++;
            Assert.Null(scopeId);
            return allowed ? Task.CompletedTask : throw new UserFriendlyException("Only a site admin.");
        }
    }

    [Fact]
    public async Task Every_route_asks_the_applications_rights_before_anything_else()
    {
        await using NotifyApp app = await StartAsync();
        NotifyMailController routes = Routes(app, allowed: false);
        Guid id = Guid.NewGuid();
        Func<Task>[] calls =
        [
            () => routes.Settings(default),
            () => routes.SaveSettings(new MailSettingsInput(false, null), default),
            () => routes.Test(new MailTestInput("ana@example.test"), default),
            () => routes.List(null, null),
            () => routes.Entry(id, default),
            () => routes.Retry(id, default),
        ];
        foreach (Func<Task> call in calls)
        {
            UserFriendlyException refused = await Assert.ThrowsAsync<UserFriendlyException>(call);
            Assert.Equal("Only a site admin.", refused.Message);
        }

        Assert.Empty(Directory.GetFiles(_pickup));
        Assert.Equal(0, (await app.Get<NotifyMailLog>().ListAsync(null, null, 0, 50, default)).Total);
    }

    [Fact]
    public async Task The_test_message_goes_once_in_the_callers_language_and_comes_back_as_logged()
    {
        await using NotifyApp app = await StartAsync();
        NotifyMailController routes = Routes(app);

        MailLogDto sent = await routes.Test(new MailTestInput(" ana@example.test "), default);
        Assert.Equal((MailStatus.Sent, "test", NotifyMailTemplates.Test, "ana@example.test", 1, 1), (sent.Status, sent.Source, sent.Template, sent.Address, sent.Attempts, sent.MaxAttempts));
        Assert.Equal("Test message from this server", sent.Subject);
        Assert.Contains("Hello ana@example.test, mail from this server works.", sent.Text);
        // The time itself goes in the model, written in the recipient's time zone (the site's, UTC, for an address alone).
        Assert.Matches(@"Sent \d{4}-\d{2}-\d{2} \d{2}:\d{2} \(UTC\)\.", sent.Text);
        Assert.Single(Directory.GetFiles(_pickup, "*.eml"));

        // The sender's name, once saved; the caller's language, Arabic here.
        await app.Get<MailSender>().SaveAsync(new MailSettingsInput(false, null, FromName: "Example"), default);
        CultureInfo before = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = new CultureInfo("ar-SA");
        try
        {
            MailLogDto arabic = await routes.Test(new MailTestInput("ana@example.test"), default);
            Assert.Equal(("ar", "رسالة تجريبية من Example"), (arabic.Language, arabic.Subject));
        }
        finally
        {
            CultureInfo.CurrentUICulture = before;
        }
    }

    [Fact]
    public async Task The_test_message_needs_an_email_address()
    {
        await using NotifyApp app = await StartAsync();
        UserFriendlyException refused = await Assert.ThrowsAsync<UserFriendlyException>(() => Routes(app).Test(new MailTestInput("ana"), default));
        Assert.Equal("'ana' isn't an email address.", refused.Message);
        Assert.Empty(Directory.GetFiles(_pickup));
    }

    [Fact]
    public async Task The_settings_go_through_the_sender_and_a_new_password_still_needs_the_step_up()
    {
        await using NotifyApp app = await StartAsync();
        NotifyMailController routes = Routes(app);
        Assert.Equal((false, MailModes.Pickup, false), ((await routes.Settings(default)) is var s ? (s.Enabled, s.Mode, s.ReadOnly) : default));

        UserFriendlyException refused = await Assert.ThrowsAsync<UserFriendlyException>(() =>
            routes.SaveSettings(new MailSettingsInput(true, "smtp.example.test", Password: "s3cret", FromAddress: "notify@example.test"), default));
        Assert.Equal(NotifyMailErrors.NoStepUp, refused.Code);

        MailSettingsDto saved = await routes.SaveSettings(new MailSettingsInput(true, "smtp.example.test", FromAddress: "notify@example.test"), default);
        Assert.Equal(("smtp.example.test", false), (saved.Host, saved.HasPassword));
    }

    [Fact]
    public async Task The_log_lists_shows_and_tries_a_failed_message_again()
    {
        await using NotifyApp app = await StartAsync();
        NotifyMailController routes = Routes(app);
        Flaky flaky = app.Get<Flaky>();
        flaky.FailNext = 1;
        NotifySent sent = await app.Get<INotifyMessenger>().SendAsync(
            new NotifyMessage("ping", [NotifyRecipient.Address("+966500000001")], new Dictionary<string, object?> { ["n"] = 1 }, "flaky") { Retry = false }, default);
        Guid id = Assert.Single(sent.Messages);

        MailLogPageDto failed = await routes.List(MailStatus.Failed, "+9665");
        Assert.Equal(id, Assert.Single(failed.Items).Id);
        Assert.Equal("Ping 1", (await routes.Entry(id, default)).Text.Trim());

        MailLogDto retried = await routes.Retry(id, default);
        Assert.Equal((MailStatus.Sent, 2), (retried.Status, retried.Attempts));
        Assert.Single(flaky.Delivered);

        UserFriendlyException again = await Assert.ThrowsAsync<UserFriendlyException>(() => routes.Retry(id, default));
        Assert.Equal("This message was sent.", again.Message);
        await Assert.ThrowsAsync<EntityNotFoundException>(() => routes.Entry(Guid.NewGuid(), default));
        await Assert.ThrowsAsync<EntityNotFoundException>(() => routes.Retry(Guid.NewGuid(), default));
    }

    [Fact]
    public async Task Without_the_packages_mail_every_route_answers_not_found()
    {
        await using NotifyApp app = await NotifyApp.StartAsync();
        NotifyMailController routes = Routes(app);
        Guid id = Guid.NewGuid();
        Func<Task>[] calls =
        [
            () => routes.Settings(default),
            () => routes.SaveSettings(new MailSettingsInput(false, null), default),
            () => routes.Test(new MailTestInput("ana@example.test"), default),
            () => routes.List(null, null),
            () => routes.Entry(id, default),
            () => routes.Retry(id, default),
        ];
        foreach (Func<Task> call in calls)
        {
            EntityNotFoundException missing = await Assert.ThrowsAsync<EntityNotFoundException>(call);
            Assert.Contains("AddNotifyMail", missing.Message);
        }
    }
}
