using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Volo.Abp.Domain.Entities;
using Volo.Abp.EntityFrameworkCore;

namespace AbpNotify;

// Mail: the site's SMTP server, and the outbox and log every channel's messages go through. The application maps the
// tables in its own context (ConfigureNotifyMail) under the names a table made before keeps.

/// <summary>
/// One message to one address, ready to go: its text and HTML bodies, the Message-ID replies will refer to, where answers
/// go, and the thread it's part of.
/// </summary>
public sealed record NotifyMailMessage(string ToAddress, string? ToName, string Subject, string Text, string Html, string? MessageId = null, string? ReplyTo = null,
    string? Thread = null);

/// <summary>How the connection to the SMTP server is secured.</summary>
public static class MailSecurity
{
    public const string None = "none";
    public const string StartTls = "startTls";
    public const string Tls = "tls";

    public static readonly IReadOnlyList<string> All = [None, StartTls, Tls];
}

/// <summary>How the site sends mail now: through its SMTP server, into the pickup folder, or not at all.</summary>
public static class MailModes
{
    public const string Smtp = "smtp";
    public const string Pickup = "pickup";
    public const string Off = "off";
}

/// <summary>Which way a logged message went. The package writes and sends only what goes out; the application may log what comes in.</summary>
public static class MailDirection
{
    public const string Out = "out";
    public const string In = "in";
}

/// <summary>
/// Where a message going out is: queued (not tried yet, or waiting to be tried again), sent, or failed (it won't be tried
/// again: its tries ran out, or its template couldn't render). An application logging mail coming in adds its own words
/// (received, ignored); the package reads only these.
/// </summary>
public static class MailStatus
{
    public const string Queued = "queued";
    public const string Sent = "sent";
    public const string Failed = "failed";
}

/// <summary>The site's SMTP server: one row. The password is kept protected (Data Protection), and never returned.</summary>
public class MailSettings : Entity<Guid>
{
    public static readonly Guid SiteId = Guid.Parse("00000000-0000-0000-0000-0000000000a1");

    protected MailSettings()
    {
    }

    public MailSettings(Guid id) : base(id)
    {
    }

    public bool Enabled { get; set; }
    public string? Host { get; set; }
    public int Port { get; set; } = 587;
    public string Security { get; set; } = MailSecurity.StartTls;
    public string? Username { get; set; }

    [JsonIgnore]
    public string? ProtectedPassword { get; set; }

    public string? FromAddress { get; set; }
    public string? FromName { get; set; }
    public DateTime UpdatedAt { get; set; }
}

/// <summary>
/// One message in or out, whatever the channel: to whom, what it said, what it was about (a scope and a subject, by id,
/// with the subject's key as it was), what sent it, and how its delivery went. Going out, it's the outbox: a message is
/// written here before it's delivered, and tried again from here.
/// </summary>
public class MailLogEntry : Entity<Guid>
{
    /// <summary>How long a claimed message is left alone before another try may take it.</summary>
    public static readonly TimeSpan Claim = TimeSpan.FromMinutes(10);

    /// <summary>The waits after each failed try; once they run out, the message has failed.</summary>
    public static readonly IReadOnlyList<TimeSpan> Backoff =
        [TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15), TimeSpan.FromHours(1), TimeSpan.FromHours(4)];

    protected MailLogEntry()
    {
    }

    public MailLogEntry(Guid id, string direction, string channel) : base(id)
    {
        Direction = direction;
        Channel = channel;
    }

    public string Direction { get; private set; } = MailDirection.Out;
    public string Channel { get; private set; } = "email";
    public string Status { get; set; } = MailStatus.Queued;
    public string? Template { get; set; }
    public string? Source { get; set; }
    public Guid? ScopeId { get; set; }
    public Guid? SubjectId { get; set; }
    public string? SubjectKey { get; set; }
    public Guid? AccountId { get; set; }
    public string Address { get; set; } = "";
    public string? Name { get; set; }
    public string? Language { get; set; }
    public string? Subject { get; set; }
    public string? Markdown { get; set; }
    public string Text { get; set; } = "";
    public string Html { get; set; } = "";
    public string MessageId { get; set; } = "";

    /// <summary>Where answers go, and the thread the message is part of (Message-IDs), for deliveries tried again.</summary>
    public string? ReplyTo { get; set; }

    public string? Thread { get; set; }
    public int Attempts { get; set; }
    public int MaxAttempts { get; set; } = Backoff.Count + 1;
    public DateTime? NextAttemptAt { get; set; }
    public string? Error { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? SentAt { get; set; }

    public NotifyDelivery Delivery() => new(Id, Address, Name, Subject, Markdown ?? Text, Text, Html, Language ?? "en", MessageId, ReplyTo, Thread);

    /// <summary>A delivery went: sent.</summary>
    public void Delivered(DateTime now)
    {
        Attempts++;
        Status = MailStatus.Sent;
        SentAt = now;
        NextAttemptAt = null;
        Error = null;
    }

    /// <summary>A delivery failed: tried again after the next wait, or failed for good once the tries run out.</summary>
    public void Undelivered(string error, DateTime now)
    {
        Attempts++;
        Error = error.Length > 2000 ? error[..2000] : error;
        if (Attempts >= MaxAttempts)
        {
            Status = MailStatus.Failed;
            NextAttemptAt = null;
        }
        else
        {
            Status = MailStatus.Queued;
            NextAttemptAt = now + Backoff[Math.Min(Attempts, Backoff.Count) - 1];
        }
    }
}

/// <summary>The application's context, holding mail's tables (<see cref="NotifyMailModel.ConfigureNotifyMail"/>).</summary>
public interface INotifyMailDbContext : IEfCoreDbContext
{
    DbSet<MailSettings> MailSettings { get; }

    DbSet<MailLogEntry> MailLog { get; }
}

public static class NotifyMailModel
{
    /// <summary>
    /// Maps <c>mail_settings</c> and <c>mail_log</c> in <paramref name="schema"/> (the context's default when null), with
    /// <paramref name="columns"/> naming the scope and subject columns a table made before keeps, as for notices.
    /// </summary>
    public static ModelBuilder ConfigureNotifyMail(this ModelBuilder builder, string? schema = null, NotifyColumns? columns = null)
    {
        columns ??= new NotifyColumns();
        builder.Entity<MailSettings>(b =>
        {
            b.ToTable("mail_settings", schema);
            b.HasKey(m => m.Id);
            b.Property(m => m.Id).ValueGeneratedNever();
            b.Property(m => m.Host).HasMaxLength(255);
            b.Property(m => m.Security).HasMaxLength(16).IsRequired();
            b.Property(m => m.Username).HasMaxLength(255);
            b.Property(m => m.FromAddress).HasMaxLength(320);
            b.Property(m => m.FromName).HasMaxLength(200);
        });
        builder.Entity<MailLogEntry>(b =>
        {
            b.ToTable("mail_log", schema);
            b.HasKey(e => e.Id);
            b.Property(e => e.Id).ValueGeneratedNever();
            b.Property(e => e.Direction).HasMaxLength(8).IsRequired();
            b.Property(e => e.Channel).HasMaxLength(100).IsRequired();
            b.Property(e => e.Status).HasMaxLength(16).IsRequired();
            b.Property(e => e.Template).HasMaxLength(100);
            b.Property(e => e.Source).HasMaxLength(100);
            b.Property(e => e.ScopeId).HasColumnName(columns.Scope);
            b.Property(e => e.SubjectId).HasColumnName(columns.SubjectId);
            b.Property(e => e.SubjectKey).HasColumnName(columns.SubjectKey).HasMaxLength(64);
            b.Property(e => e.Address).HasMaxLength(320).IsRequired();
            b.Property(e => e.Name).HasMaxLength(255);
            b.Property(e => e.Language).HasMaxLength(35);
            b.Property(e => e.Subject).HasMaxLength(1000);
            b.Property(e => e.MessageId).HasMaxLength(255).IsRequired();
            b.Property(e => e.ReplyTo).HasMaxLength(320);
            b.Property(e => e.Thread).HasMaxLength(255);
            b.Property(e => e.Error).HasMaxLength(2000);
            b.HasIndex(e => new { e.Status, e.NextAttemptAt });
            b.HasIndex(e => new { e.SubjectId, e.CreatedAt });
            b.HasIndex(e => e.CreatedAt);
            b.HasIndex(e => e.MessageId);
            b.HasIndex(e => new { e.Source, e.Address, e.CreatedAt }); // what one source got from one sender lately
        });
        return builder;
    }
}
