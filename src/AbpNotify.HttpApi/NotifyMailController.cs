using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Volo.Abp;
using Volo.Abp.AspNetCore.Mvc;
using Volo.Abp.Domain.Entities;
using Volo.Abp.Uow;

namespace AbpNotify;

/// <summary>An address to send the test message to.</summary>
public sealed record MailTestInput(string To);

/// <summary>
/// The site's mail, for whoever <see cref="INotifyRights"/> allows to manage the site's notices: how it goes out (SMTP,
/// a pickup folder, or not at all), a test message, and the log of every message the outbox kept. A new password takes
/// the application's step-up (<see cref="INotifyMailStepUp"/>), refused without one. On a server without AbpNotify's mail
/// (<see cref="NotifyMailServices.AddNotifyMail"/>), every route answers 404.
/// </summary>
[Route("api/notify/mail")]
[Authorize]
[UnitOfWork(IsDisabled = true)] // the sender, outbox and log keep their own units of work
[ApiExplorerSettings(IgnoreApi = false)]
public class NotifyMailController(IServiceProvider services, INotifyRights rights) : AbpControllerBase
{
    /// <summary>How mail goes out. The password is never returned; <c>readOnly</c> when the server's configuration holds the settings.</summary>
    [HttpGet("settings")]
    public async Task<MailSettingsDto> Settings(CancellationToken cancellationToken)
    {
        await rights.EnsureMayManageAsync(null, cancellationToken);
        return await Mail.GetAsync(cancellationToken);
    }

    /// <summary>Saves the SMTP settings. A null password keeps the stored one; a new one takes the application's step-up.</summary>
    [HttpPut("settings")]
    public async Task<MailSettingsDto> SaveSettings([FromBody] MailSettingsInput input, CancellationToken cancellationToken)
    {
        await rights.EnsureMayManageAsync(null, cancellationToken);
        return await Mail.SaveAsync(input, cancellationToken);
    }

    /// <summary>
    /// Sends the test message (<see cref="NotifyMailTemplates.Test"/>) to an address, once (no retries), and answers it as
    /// logged: sent, or failed with the mail server's error.
    /// </summary>
    [HttpPost("test")]
    public async Task<MailLogDto> Test([FromBody] MailTestInput input, CancellationToken cancellationToken)
    {
        await rights.EnsureMayManageAsync(null, cancellationToken);
        MailSender mail = Mail;
        if (string.IsNullOrWhiteSpace(input.To) || !services.GetRequiredService<EmailChannel>().IsAddress(input.To.Trim()))
        {
            throw new UserFriendlyException($"'{input.To}' isn't an email address.");
        }

        INotifyMessenger outbox = services.GetRequiredService<INotifyMessenger>();
        if (!outbox.HasTemplate(NotifyMailTemplates.Test))
        {
            throw new UserFriendlyException($"There's no test message here: the application's templates have no '{NotifyMailTemplates.Test}'.");
        }

        string from = (await mail.GetAsync(cancellationToken)).FromName is { Length: > 0 } name
            ? name
            : services.GetRequiredService<IOptions<NotifyMailOptions>>().Value.DefaultFromName;
        NotifySent sent = await outbox.SendAsync(new NotifyMessage(NotifyMailTemplates.Test, [NotifyRecipient.Address(input.To.Trim())],
            new Dictionary<string, object?>
            {
                ["from"] = from,
                // The time itself, so an application's own engine formats it (a Liquid date filter); the package's renderer
                // writes it in the recipient's time zone.
                ["now"] = DateTime.UtcNow,
            },
            services.GetRequiredService<IOptions<NotifyOptions>>().Value.MailChannel, Source: "test")
        {
            Language = CultureInfo.CurrentUICulture.Name is { Length: > 0 } language ? language : null,
            Retry = false,
        }, cancellationToken);
        return sent.Messages.Count > 0 && await Log.GetAsync(sent.Messages[0], cancellationToken) is { } logged
            ? logged
            : throw new UserFriendlyException("The test message wasn't kept: mail isn't sent from this server.");
    }

    /// <summary>The log, newest first: by status (queued, sent, failed) and text in the address, name, subject or subject's key; at most 200 at a time.</summary>
    [HttpGet("log")]
    public async Task<MailLogPageDto> List([FromQuery] string? status, [FromQuery] string? q, [FromQuery] int skip = 0, [FromQuery] int take = 50,
        CancellationToken cancellationToken = default)
    {
        await rights.EnsureMayManageAsync(null, cancellationToken);
        return await Log.ListAsync(status, q, skip, take, cancellationToken);
    }

    /// <summary>One message with its bodies as the person got them; a code's or a link's text was never kept.</summary>
    [HttpGet("log/{id:guid}")]
    public async Task<MailLogDto> Entry(Guid id, CancellationToken cancellationToken)
    {
        await rights.EnsureMayManageAsync(null, cancellationToken);
        return await Log.GetAsync(id, cancellationToken) ?? throw new EntityNotFoundException(typeof(MailLogEntry), id);
    }

    /// <summary>Tries a message that hasn't gone (queued or failed) again now; refused for one sent, one coming in, or a secret.</summary>
    [HttpPost("log/{id:guid}/retry")]
    public async Task<MailLogDto> Retry(Guid id, CancellationToken cancellationToken)
    {
        await rights.EnsureMayManageAsync(null, cancellationToken);
        NotifyOutbox outbox = services.GetService<NotifyOutbox>() ?? throw NoMail();
        return NotifyMailLog.Dto(await outbox.RetryAsync(id, cancellationToken) ?? throw new EntityNotFoundException(typeof(MailLogEntry), id));
    }

    private MailSender Mail => services.GetService<MailSender>() ?? throw NoMail();

    private NotifyMailLog Log => services.GetService<NotifyMailLog>() ?? throw NoMail();

    private static EntityNotFoundException NoMail() =>
        new("This server doesn't send mail through AbpNotify: the application calls AddNotifyMail (or uses AbpNotify.Guard) to have it.");
}
