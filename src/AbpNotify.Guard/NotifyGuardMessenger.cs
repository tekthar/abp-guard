using AbpGuard;

namespace AbpNotify.Guard;

/// <summary>
/// Guard's messages through AbpNotify's outbox: by email (the site's mail server or pickup folder, in the log) and by
/// any channel that reaches people one by one and carries short messages (SMS, WhatsApp, a chat, a phone). A link or a
/// code (<see cref="GuardMessageKinds.CarriesSecret"/>) is a secret: delivered as rendered, now and once, kept in the log
/// without its text, and never tried again.
/// </summary>
public sealed class NotifyGuardMessenger(INotifyMessenger outbox, INotifyChannels channels, ChannelAddressBook addresses, MailSender mail) : IGuardMessenger
{
    public async Task<IReadOnlyList<GuardChannel>> ReachAsync(Guid accountId, string? emailAddress, CancellationToken cancellationToken)
    {
        List<GuardChannel> found = [];
        if (emailAddress is { Length: > 0 } address && await mail.ReadyAsync(cancellationToken))
        {
            found.Add(new GuardChannel("email", "Email", address));
        }

        foreach (MyChannelDto channel in await addresses.MineAsync(accountId, cancellationToken))
        {
            if (channel is { Ready: true, Verified: true, Address: { } verified })
            {
                found.Add(new GuardChannel(channel.Channel, channel.Name, verified));
            }
        }

        return found;
    }

    /// <summary>Email, then each channel that reaches people one by one and carries short messages.</summary>
    public async Task<IReadOnlyList<GuardMethod>> MethodsAsync(CancellationToken cancellationToken)
    {
        List<GuardMethod> methods = [new GuardMethod("email", "Email", await mail.ReadyAsync(cancellationToken))];
        await using INotifyChannelsLease lease = await channels.LeaseAsync(cancellationToken);
        foreach (NotifyChannelEntry entry in lease.Items)
        {
            if (entry.Channel is IPersonalNotifyChannel personal && entry.Channel.Kinds.Contains(NotifyTemplateKinds.Message))
            {
                methods.Add(new GuardMethod(entry.Key, personal.Name, await entry.Channel.ReadyAsync(cancellationToken)));
            }
        }

        return methods;
    }

    public async Task<GuardSendResult> SendAsync(GuardMessage message, CancellationToken cancellationToken)
    {
        NotifyRecipient to = message.AccountId is { } accountId ? NotifyRecipient.Person(accountId) : NotifyRecipient.Address(message.Address!, message.Name);
        NotifySent sent = await outbox.SendAsync(new NotifyMessage(message.Kind, [to], message.Model, message.Channel, Source: message.Source)
        {
            Language = message.Language,
            Secret = message.Secret,
            Retry = !message.Secret,
        }, cancellationToken);
        return new GuardSendResult(sent.Sent, sent.Unreachable);
    }
}
