namespace AbpNotify;

/// <summary>
/// Who a message goes to: a person (an account), a group's members (where the application has groups), or an address on
/// the message's channel.
/// </summary>
public sealed record NotifyRecipient(string Kind, string Value, string? Name = null)
{
    public const string PersonKind = "person";
    public const string GroupKind = "group";
    public const string AddressKind = "address";

    public static NotifyRecipient Person(Guid accountId) => new(PersonKind, accountId.ToString());

    public static NotifyRecipient Group(Guid groupId) => new(GroupKind, groupId.ToString());

    public static NotifyRecipient Address(string address, string? name = null) => new(AddressKind, address, name);
}

/// <summary>
/// A message for the application to render and send: a template and its model, to recipients on a channel (the mail
/// channel when null), with what it's about and what sent it for the application's log. Later leaves delivery to the
/// background; a secret (a code) is sent now and once, and its text isn't kept. The rest only grows, each with a default
/// a channel or a sender built before it never sees.
/// </summary>
public sealed record NotifyMessage(string Template, IReadOnlyList<NotifyRecipient> To, IReadOnlyDictionary<string, object?> Model, string? Channel = null,
    Guid? ScopeId = null, Guid? SubjectId = null, string? SubjectKey = null, string? Source = null, bool Later = false)
{
    public bool Secret { get; init; }

    /// <summary>The language and time zone for recipients who have none (addresses typed alone); else the site's.</summary>
    public string? Language { get; init; }

    public string? TimeZone { get; init; }

    /// <summary>Whether a delivery that fails is tried again (a few times, waiting longer each time); a secret never is.</summary>
    public bool Retry { get; init; } = true;

    /// <summary>Where answers go; with <see cref="TagReplyTo"/>, each recipient's own address there, where the application tags it.</summary>
    public string? ReplyTo { get; init; }

    public bool TagReplyTo { get; init; }

    /// <summary>The thread the message is part of (a Message-ID every message about one thing refers to).</summary>
    public string? Thread { get; init; }
}

/// <summary>What a send did: sent now, waiting to be tried again, or failed; and how many people the channel couldn't reach.</summary>
public sealed record NotifySent(int Sent, int Retrying, int Failed, int Unreachable, IReadOnlyList<Guid> Messages);

/// <summary>
/// The application's messages: it renders a template for each recipient, keeps the message, delivers it and tries
/// again when delivery fails. Throws when the template or the channel doesn't exist.
/// </summary>
public interface INotifyMessenger
{
    Task<NotifySent> SendAsync(NotifyMessage message, CancellationToken cancellationToken);

    /// <summary>Whether the application has a template by this key.</summary>
    bool HasTemplate(string key);
}

/// <summary>A person as the notices see them: their name, email, language and time zone (null: the site's).</summary>
public sealed record NotifyPerson(Guid Id, string Name, string? Email, string? Language, string? TimeZone);
