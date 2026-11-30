using System.Security.Cryptography;
using System.Text.Json.Serialization;
using AbpConnections;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using MimeKit;
using Volo.Abp;

namespace AbpNotify;

/// <summary>
/// How mail is set up, from the application: the Data Protection purpose its SMTP password is kept under (never change
/// it once one is saved), the configuration section mail reads (<c>{Section}:Disabled</c>, <c>{Section}:PickupFolder</c>,
/// <c>{Section}:Smtp</c>, <c>{Section}:KeepDays</c>), whether the server keeps its SMTP settings in configuration
/// (read-only, as <c>{Section}:Smtp</c>) rather than in the database, and its names: the sender's when none is set, the
/// domain Message-IDs are made in, and where a development server keeps the pickup folder.
/// </summary>
public sealed class NotifyMailOptions
{
    public string PasswordPurpose { get; set; } = "AbpNotify.Mail.Smtp";

    public string ConfigurationSection { get; set; } = "Mail";

    /// <summary>The SMTP settings are the server's configuration's (<c>{Section}:Smtp</c>): shown, never saved here.</summary>
    public bool SettingsInConfiguration { get; set; }

    public string DefaultFromName { get; set; } = "this server";

    public string DefaultFromAddress { get; set; } = "notify@localhost";

    /// <summary>The setting holding the application's public address, whose host Message-IDs are made in without a sender address.</summary>
    public string? PublicUrlSetting { get; set; }

    public string DefaultDomain { get; set; } = "localhost";

    /// <summary>The setting holding the folder a development server keeps its data in; its <c>mail</c> is the pickup folder there.</summary>
    public string? DataRootSetting { get; set; }

    /// <summary>What the log keeps of a secret message's text: one text, so it's known again and never sent as it is.</summary>
    public string SecretPlaceholder { get; set; } = "(A one-time code. Its text isn't kept.)";

    /// <summary>What the log kept of a secret before: still a secret's (an application renamed, a placeholder reworded).</summary>
    public List<string> FormerSecretPlaceholders { get; } = [];

    /// <summary>
    /// Whether the outbox's worker removes messages past <c>{Section}:KeepDays</c> (sparing legal holds). Off when another
    /// job keeps the log: AbpNotify.Guard turns it off while Guard's retention sweeps the log, on the period admins set.
    /// </summary>
    public bool PruneLog { get; set; } = true;
}

/// <summary>
/// The application's step-up, asked before a new SMTP password is saved: it throws when the person hasn't stepped up.
/// Without one registered, a new password is refused, never saved unasked.
/// </summary>
public interface INotifyMailStepUp
{
    Task EnsureAsync(CancellationToken cancellationToken);
}

/// <summary>
/// How the site sends mail: <c>smtp</c>, <c>pickup</c> (a folder of .eml files), or <c>off</c>. <c>DisabledByServer</c>:
/// the server's configuration switches sending off, whatever is set here; <c>ReadOnly</c>: the settings are the server's
/// configuration's.
/// </summary>
public sealed record MailSettingsDto(bool Enabled, string? Host, int Port, string Security, string? Username, bool HasPassword, string? FromAddress, string? FromName,
    string Mode, string? PickupFolder, bool DisabledByServer)
{
    public bool ReadOnly { get; init; }
}

/// <summary>SMTP settings to save. A null password keeps the stored one; <see cref="ClearPassword"/> removes it.</summary>
public sealed record MailSettingsInput([property: JsonRequired] bool Enabled, string? Host, int Port = 587, string Security = MailSecurity.StartTls, string? Username = null,
    string? Password = null, bool ClearPassword = false, string? FromAddress = null, string? FromName = null);

/// <summary>
/// The site's mail: SMTP through MailKit when it's set up and on, else a pickup folder (<c>{Section}:PickupFolder</c>,
/// or the data folder's <c>mail</c> on a development server) that keeps each message as one .eml file, its plain text
/// holding what the message says. <c>{Section}:Disabled</c> switches SMTP off for the whole server, whatever is saved:
/// for a copy of a real site, a test server, or any server that must never send mail. The email channel sends through
/// it; nothing else should, so every message is in the log.
/// </summary>
public class MailSender(IServiceScopeFactory scopes, IDataProtectionProvider protection, IConfiguration configuration, IServiceProvider services,
    IOptions<NotifyMailOptions> options)
{
    // A host without a hosting environment (a test, a tool) is no development server.
    private IHostEnvironment? Environment => services.GetService<IHostEnvironment>();

    private NotifyMailOptions Options => options.Value;

    private IDataProtector Protector => protection.CreateProtector(Options.PasswordPurpose);

    private string Setting(string name) => $"{Options.ConfigurationSection}:{name}";

    /// <summary>Whether the server's configuration switches SMTP off (<c>{section}:Disabled</c>).</summary>
    public static bool IsDisabled(IConfiguration configuration, string section = "Mail") => bool.TryParse(configuration[$"{section}:Disabled"], out bool disabled) && disabled;

    public bool DisabledByServer => IsDisabled(configuration, Options.ConfigurationSection);

    /// <summary>The pickup folder: configured, or the data folder's <c>mail</c> on a development server; none in production unless configured.</summary>
    public string? PickupFolder =>
        configuration[Setting("PickupFolder")] is { Length: > 0 } folder ? Path.GetFullPath(folder)
        : Environment is { } environment && environment.IsDevelopment()
            ? Path.Combine(Path.GetFullPath((Options.DataRootSetting is { } root ? configuration[root] : null) ?? Path.Combine(environment.ContentRootPath, "App_Data")), "mail")
            : null;

    public async Task<MailSettingsDto> GetAsync(CancellationToken cancellationToken)
    {
        MailSettings s = await LoadAsync(cancellationToken) ?? new MailSettings(MailSettings.SiteId);
        return new MailSettingsDto(s.Enabled, s.Host, s.Port, s.Security, s.Username, s.ProtectedPassword is not null, s.FromAddress, s.FromName, Mode(s), PickupFolder,
            DisabledByServer)
        {
            ReadOnly = Options.SettingsInConfiguration,
        };
    }

    /// <summary>Saves the SMTP settings. A new password takes the application's step-up, and is refused without one.</summary>
    public async Task<MailSettingsDto> SaveAsync(MailSettingsInput input, CancellationToken cancellationToken)
    {
        if (Options.SettingsInConfiguration)
        {
            throw new UserFriendlyException($"The mail server is set in the server's configuration ({Setting("Smtp")}), not here.");
        }

        if (!MailSecurity.All.Contains(input.Security))
        {
            throw new UserFriendlyException($"Security is {string.Join(", ", MailSecurity.All)}.");
        }

        if (input.Port is < 1 or > 65535)
        {
            throw new UserFriendlyException("The port is between 1 and 65535.");
        }

        if (input.Enabled && (string.IsNullOrWhiteSpace(input.Host) || string.IsNullOrWhiteSpace(input.FromAddress)))
        {
            throw new UserFriendlyException("Sending mail needs a server and a sender address.");
        }

        if (!string.IsNullOrWhiteSpace(input.FromAddress) && !MailboxAddress.TryParse(input.FromAddress, out _))
        {
            throw new UserFriendlyException($"'{input.FromAddress}' isn't an email address.");
        }

        if (!input.ClearPassword && !string.IsNullOrEmpty(input.Password))
        {
            // Asked for here, not when the sender is made: an application's step-up may itself send through the outbox
            // (a code by mail), which takes this sender.
            List<INotifyMailStepUp> stepUps = [.. services.GetServices<INotifyMailStepUp>()];
            if (stepUps.Count == 0)
            {
                throw new UserFriendlyException("A new password for the mail server needs this server's step-up, which it doesn't ask for: its application registers one (INotifyMailStepUp).",
                    NotifyMailErrors.NoStepUp);
            }

            foreach (INotifyMailStepUp stepUp in stepUps)
            {
                await stepUp.EnsureAsync(cancellationToken);
            }
        }

        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        MailSettings s = await db.MailSettings.FirstOrDefaultAsync(x => x.Id == MailSettings.SiteId, cancellationToken)
            ?? db.MailSettings.Add(new MailSettings(MailSettings.SiteId)).Entity;
        s.Enabled = input.Enabled;
        s.Host = Blank(input.Host);
        s.Port = input.Port;
        s.Security = input.Security;
        s.Username = Blank(input.Username);
        s.FromAddress = Blank(input.FromAddress);
        s.FromName = Blank(input.FromName);
        if (input.ClearPassword)
        {
            s.ProtectedPassword = null;
        }
        else if (!string.IsNullOrEmpty(input.Password))
        {
            s.ProtectedPassword = Protector.Protect(input.Password);
        }

        s.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(cancellationToken);
        return await GetAsync(cancellationToken);
    }

    public async Task<string> ModeAsync(CancellationToken cancellationToken = default) => Mode(await LoadAsync(cancellationToken));

    public async Task<bool> ReadyAsync(CancellationToken cancellationToken = default) => await ModeAsync(cancellationToken) != MailModes.Off;

    /// <summary>The domain Message-IDs are made in: the sender address's, else the application's public address's host.</summary>
    public async Task<string> DomainAsync(CancellationToken cancellationToken = default)
    {
        MailSettings? s = await LoadAsync(cancellationToken);
        if (s?.FromAddress is { } from && from.LastIndexOf('@') is > 0 and int at && at < from.Length - 1)
        {
            return from[(at + 1)..];
        }

        return Options.PublicUrlSetting is { } setting && Uri.TryCreate(configuration[setting], UriKind.Absolute, out Uri? url) ? url.Host : Options.DefaultDomain;
    }

    public async Task SendAsync(NotifyMailMessage message, CancellationToken cancellationToken = default)
    {
        MailSettings? s = await LoadAsync(cancellationToken);
        string mode = Mode(s);
        MimeMessage mime = new()
        {
            Subject = message.Subject,
            Body = new BodyBuilder { TextBody = message.Text, HtmlBody = message.Html }.ToMessageBody(),
        };
        mime.From.Add(new MailboxAddress(s?.FromName ?? Options.DefaultFromName, s?.FromAddress ?? Options.DefaultFromAddress));
        mime.To.Add(new MailboxAddress(message.ToName ?? message.ToAddress, message.ToAddress));
        if (message.MessageId is { Length: > 0 } id)
        {
            mime.MessageId = id;
        }

        if (message.ReplyTo is { Length: > 0 } replyTo && MailboxAddress.TryParse(replyTo, out MailboxAddress? answers))
        {
            mime.ReplyTo.Add(answers);
        }

        if (message.Thread is { Length: > 0 } thread)
        {
            // Every message about one thing refers to the same id, so mail programs keep them together.
            mime.InReplyTo = thread;
            mime.References.Add(thread);
        }

        // RFC 3834: a machine wrote this, so auto-responders don't answer it and mail loops stop here; and the header
        // Exchange and Outlook read instead: no out-of-office or read receipts back.
        mime.Headers.Add("Auto-Submitted", "auto-generated");
        mime.Headers.Add("X-Auto-Response-Suppress", "All");

        switch (mode)
        {
            case MailModes.Smtp:
                using (SmtpClient client = new())
                {
                    SecureSocketOptions security = s!.Security switch
                    {
                        MailSecurity.Tls => SecureSocketOptions.SslOnConnect,
                        MailSecurity.StartTls => SecureSocketOptions.StartTls,
                        _ => SecureSocketOptions.None,
                    };
                    // The outbound rules apply to the mail server as to every call out (AbpConnections).
                    OutboundGuard.EnsureListed(OutboundGuard.From(configuration), s.Host!, s.Port);
                    await client.ConnectAsync(s.Host!, s.Port, security, cancellationToken);
                    if (s.Username is { } user && Password(s) is { } password)
                    {
                        await client.AuthenticateAsync(user, password, cancellationToken);
                    }

                    await client.SendAsync(mime, cancellationToken);
                    await client.DisconnectAsync(true, cancellationToken);
                }

                break;
            case MailModes.Pickup:
                string folder = PickupFolder!;
                Directory.CreateDirectory(folder);
                string file = Path.Combine(folder, $"{DateTime.UtcNow:yyyyMMddHHmmssfff}-{Guid.NewGuid():N}.eml");
                await using (FileStream stream = File.Create(file))
                {
                    await mime.WriteToAsync(stream, cancellationToken);
                }

                break;
            default:
                throw new UserFriendlyException(DisabledByServer
                    ? $"Mail is switched off on this server ({Setting("Disabled")})."
                    : "Mail isn't set up: an admin sets the site's mail server first.");
        }
    }

    private string Mode(MailSettings? s) => ModeOf(s, PickupFolder, DisabledByServer);

    /// <summary>SMTP when it's set up and on and the server hasn't switched it off; else the pickup folder if there is one.</summary>
    public static string ModeOf(MailSettings? s, string? pickupFolder, bool disabled) =>
        !disabled && s is { Enabled: true, Host.Length: > 0 } ? MailModes.Smtp : pickupFolder is not null ? MailModes.Pickup : MailModes.Off;

    private string? Password(MailSettings s)
    {
        if (Options.SettingsInConfiguration)
        {
            return configuration[Setting("Smtp:Password")] is { Length: > 0 } plain ? plain : null;
        }

        try
        {
            return s.ProtectedPassword is null ? null : Protector.Unprotect(s.ProtectedPassword);
        }
        catch (CryptographicException)
        {
            return null; // the keys changed: an admin sets the password again
        }
    }

    private async Task<MailSettings?> LoadAsync(CancellationToken cancellationToken)
    {
        if (Options.SettingsInConfiguration)
        {
            return FromConfiguration();
        }

        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        INotifyMailDbContext db = scope.ServiceProvider.GetRequiredService<INotifyMailDbContext>();
        return await db.MailSettings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == MailSettings.SiteId, cancellationToken);
    }

    /// <summary>The settings as <c>{section}:Smtp</c> has them; on when it names a server, unless it says otherwise.</summary>
    private MailSettings? FromConfiguration()
    {
        IConfigurationSection smtp = configuration.GetSection(Setting("Smtp"));
        if (!smtp.Exists())
        {
            return null;
        }

        string? host = Blank(smtp["Host"]);
        return new MailSettings(MailSettings.SiteId)
        {
            Enabled = bool.TryParse(smtp["Enabled"], out bool on) ? on : host is not null,
            Host = host,
            Port = int.TryParse(smtp["Port"], out int port) ? port : 587,
            Security = smtp["Security"] is { } security && MailSecurity.All.Contains(security) ? security : MailSecurity.StartTls,
            Username = Blank(smtp["Username"]),
            // Shown only as "has a password": the plain one is read when sending.
            ProtectedPassword = smtp["Password"] is { Length: > 0 } ? "configured" : null,
            FromAddress = Blank(smtp["FromAddress"]),
            FromName = Blank(smtp["FromName"]),
        };
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

/// <summary>The codes of mail's refusals an application may answer in its own words.</summary>
public static class NotifyMailErrors
{
    /// <summary>A new SMTP password, on a server whose application registers no step-up for it.</summary>
    public const string NoStepUp = "AbpNotify:MailStepUpMissing";
}

/// <summary>
/// Mail as a channel: people's email addresses, and a rendered message sent through <see cref="MailSender"/>. Ready
/// while the site can send (SMTP, or the pickup folder).
/// </summary>
public sealed class EmailChannel(MailSender sender, IOptions<NotifyOptions> options) : INotifyChannel
{
    public string Key => options.Value.MailChannel;

    public IReadOnlyList<string> Kinds { get; } = [NotifyTemplateKinds.Email];

    public Task<bool> ReadyAsync(CancellationToken cancellationToken) => sender.ReadyAsync(cancellationToken);

    public bool IsAddress(string address) => address.Contains('@') && MailboxAddress.TryParse(address, out _);

    public Task<string?> AddressAsync(NotifyPerson person, CancellationToken cancellationToken) => Task.FromResult(person.Email);

    public Task DeliverAsync(NotifyDelivery delivery, CancellationToken cancellationToken) =>
        sender.SendAsync(new NotifyMailMessage(delivery.Address, delivery.Name, delivery.Subject ?? "", delivery.Text, delivery.Html, delivery.MessageId,
            delivery.ReplyTo, delivery.Thread), cancellationToken);
}

public static class NotifyMailServices
{
    /// <summary>
    /// Mail, for an application that maps its tables (<see cref="NotifyMailModel.ConfigureNotifyMail"/>, its context
    /// standing in for <see cref="INotifyMailDbContext"/>): the sender, and the email channel among the channels offered.
    /// </summary>
    public static IServiceCollection AddNotifyMail(this IServiceCollection services, Action<NotifyMailOptions>? configure = null)
    {
        services.AddOptions<NotifyMailOptions>();
        if (configure is not null)
        {
            services.Configure(configure);
        }

        // Once: a package built on it (AbpNotify.Guard) and the application may both ask for it.
        if (services.Any(d => d.ServiceType == typeof(MailSender)))
        {
            return services;
        }

        services.AddTransient<MailSender>();
        services.AddTransient<EmailChannel>();
        services.AddTransient<INotifyChannel>(sp => sp.GetRequiredService<EmailChannel>());
        // The outbox is the messenger; the package's renderer serves until the application registers its own templates.
        services.AddOptions<NotifyTemplateOptions>();
        services.TryAddTransient<INotifyTemplates, NotifyTemplateRenderer>();
        services.AddTransient<IConfigureOptions<NotifyTemplateOptions>, MailTestTemplate>();
        services.AddSingleton<NotifyOutboxWakeup>();
        services.AddTransient<NotifyOutbox>();
        services.AddTransient<INotifyMessenger>(sp => sp.GetRequiredService<NotifyOutbox>());
        services.AddTransient<NotifyMailLog>();
        services.AddHostedService<NotifyOutboxWorker>();
        return services;
    }
}

/// <summary>The package's own templates: the test message an admin sends to check that mail reaches people.</summary>
public static class NotifyMailTemplates
{
    /// <summary>
    /// The test message. Its model: <c>from</c> (the name mail goes out under), <c>now</c> (when it was sent, a UTC time the renderer writes in the recipient's time zone), and
    /// the outbox's <c>recipient</c>. An application with its own wording registers a template of this key.
    /// </summary>
    public const string Test = "mail.test";
}

/// <summary>The test message in English and Arabic, unless the application has its own.</summary>
internal sealed class MailTestTemplate : IConfigureOptions<NotifyTemplateOptions>
{
    public void Configure(NotifyTemplateOptions options)
    {
        if (options.Templates.ContainsKey(NotifyMailTemplates.Test))
        {
            return;
        }

        options.Add(new NotifyTemplate(NotifyMailTemplates.Test, NotifyTemplateKinds.Email, new Dictionary<string, NotifyTemplateText>
        {
            ["en"] = new("Test message from {{ from }}", "Hello {{ recipient.name }}, mail from {{ from }} works.\n\nSent {{ now }} ({{ recipient.time_zone }})."),
            ["ar"] = new("رسالة تجريبية من {{ from }}", "مرحبًا {{ recipient.name }}، البريد من {{ from }} يعمل.\n\nأُرسلت {{ now }} ({{ recipient.time_zone }})."),
        }));
    }
}
