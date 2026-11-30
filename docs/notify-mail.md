# Mail and the outbox (AbpNotify 0.12.0)

AbpNotify can send an application's messages itself. Before 0.12.0 the application rendered and sent every message
through an `INotifyMessenger` of its own. It still may. A host that calls `AddNotifyMail` gets these instead:

- **The mail server's settings**, kept in the host's database or read from its configuration.
- **An outbox** that renders each message for each recipient, keeps it in a log, delivers it on any channel, and
  tries again when delivery fails.
- **A renderer** for templates the application registers in English, Arabic or any language.
- **Routes** under `api/notify/mail` for a site admin: the settings, a test message, and the log.

`AbpNotify.Guard` puts Guard's own mail through the same outbox: sign-up, password resets, codes and alerts. It also
puts the message log in Guard's data map.

## Adding it

The tables live in the host's own context, as notices' do: `mail_settings` and `mail_log`.

```csharp
[DependsOn(typeof(AbpNotifyHttpApiModule))]
public class MyHostModule : AbpModule
{
    public override void ConfigureServices(ServiceConfigurationContext context)
    {
        context.Services.AddAbpDbContext<MyDbContext>(o =>
        {
            o.ReplaceDbContext<IConnectionsDbContext>();
            o.ReplaceDbContext<INotifyDbContext>();
            o.ReplaceDbContext<INotifyMailDbContext>();
        });
        context.Services.AddNotifyMail(o => o.PasswordPurpose = "MyApp.Mail.Smtp");
        context.Services.AddTransient<INotifyMailStepUp, MyStepUp>();   // asked before a new SMTP password is saved
        context.Services.AddTransient<INotifyPeople, MyPeople>();       // names, emails, languages, time zones
        Configure<NotifyTemplateOptions>(o => o.Add(new NotifyTemplate("welcome", NotifyTemplateKinds.Email,
            new Dictionary<string, NotifyTemplateText>
            {
                ["en"] = new("Welcome, {{ recipient.name }}", "Your board is ready: [open it]({{ link }})."),
                ["ar"] = new("أهلًا {{ recipient.name }}", "لوحتك جاهزة: [افتحها]({{ link }})."),
            })));
    }
}

public class MyDbContext(DbContextOptions<MyDbContext> options)
    : AbpDbContext<MyDbContext>(options), IConnectionsDbContext, INotifyDbContext, INotifyMailDbContext
{
    public DbSet<MailSettings> MailSettings => Set<MailSettings>();
    public DbSet<MailLogEntry> MailLog => Set<MailLogEntry>();
    // ... the other interfaces' sets

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.ConfigureConnections("my_schema");
        builder.ConfigureNotify("my_schema");
        builder.ConfigureNotifyMail("my_schema");   // mail_settings and mail_log, in your next migration
    }
}
```

With Guard, depend on `AbpNotifyGuardModule` (package `AbpNotify.Guard`). It calls `AddNotifyMail` itself; calling it
again changes nothing but the options you pass.

Without `AddNotifyMail`, nothing changes. The application's own `INotifyMessenger` serves as before, and the mail routes
answer 404.

## How mail goes out

There are three ways, chosen in this order:

1. **SMTP**, through MailKit, when it's set up and switched on.
2. **A pickup folder**, when SMTP isn't set up. Each message is kept as one `.eml` file, and its plain text holds what
   the message says. The folder is `Mail:PickupFolder`, or, on a development server, the data folder's `mail`
   (`NotifyMailOptions.DataRootSetting` names the setting holding it, else `App_Data`).
3. **Not at all** (`off`): no SMTP and no folder. Production servers have no folder unless one is configured.

`Mail:Disabled` set to `true` switches SMTP off for the whole server, whatever is saved. Use it for a copy of a real
site, a test server, or any server that must never send mail. Messages then go to the pickup folder, if there is one.

**Where the settings live:**

- **By default**, a site admin saves them (`PUT api/notify/mail/settings`). The password is kept protected with the
  application's Data Protection keys, under `NotifyMailOptions.PasswordPurpose`. Every server needs the same key ring.
  If the keys change, the password can't be read and an admin sets it again.
- **A new password takes the application's step-up** (`INotifyMailStepUp`). Without one registered, a new password is
  refused, never saved unasked, and the server warns about it at start-up. Saving without a password keeps the stored
  one; `ClearPassword` removes it.
- **With `SettingsInConfiguration`**, the settings are the server's configuration's (`Mail:Smtp:Host`, `Port`,
  `Security` (`none`, `startTls` or `tls`), `Username`, `Password`, `FromAddress`, `FromName`, `Enabled`). They're
  shown read-only and never saved.

`ConfigurationSection` renames `Mail` in all of these.

## The outbox

The outbox is the application's `INotifyMessenger`. A message names a template, its recipients, a model, and a channel;
without a channel, it goes by mail (`NotifyOptions.MailChannel`). A recipient is one of these:

- **A person** (`NotifyRecipient.Person`): `INotifyPeople` gives their name, address, language and time zone.
- **A group** (`NotifyRecipient.Group`): its members, from the application's `INotifyGroups`.
- **An address alone** (`NotifyRecipient.Address`): in the message's language and time zone, else the site's.

Each recipient's copy is rendered in their language and kept in the log before it's delivered. The model gets
`recipient` (`name`, `email`, `language`, `time_zone`) beside the message's own values.

**Delivery:**

- **Now, or later:** a message is delivered at once. One marked `Later` is left for the worker.
- **Retries:** a failed delivery is tried again after 1, 5 and 15 minutes, then 1 and 4 hours, then the message has
  failed. `Retry = false` makes the first failure final, as the test message does.
- **Several servers:** the worker on every server looks every 30 seconds, and at once when woken. A message is
  claimed before it's sent, with a conditional update, so two servers never both send it. Give
  `INotifyOutboxBroadcast` your servers' messaging to wake the others.
- **Secrets:** a message whose template carries a secret (a link or a code), or one marked `Secret`, is delivered once,
  as rendered, from memory. The log keeps `NotifyMailOptions.SecretPlaceholder` instead of its text, and its error
  keeps only the exception's type. It's never tried again, by the worker or an admin.
- **Replies:** `ReplyTo` sets where replies go. With `TagReplyTo`, the application's `INotifyReplyTo` makes an address
  for each recipient, so a reply shows whom it answers. `Thread` keeps a conversation's messages together in the
  person's mail program.

## Templates

The package's renderer serves until the application registers its own `INotifyTemplates`. It renders the templates in
`NotifyTemplateOptions`:

- **A template** has a key, a kind (`email`, or `message` for a chat or a phone), whether it carries a secret, and its
  texts by language: a subject (mail only) and a body in Markdown.
- **Placeholders** are `{{ name }}` and `{{ a.b }}`, filled from the model. A value missing from the model is left
  empty. A time (`DateTime`, `DateTimeOffset`) is written in the recipient's time zone, `yyyy-MM-dd HH:mm`.
  A template that's missing, or has no text, fails the message, and its log says why.
- **What people type is safe:** HTML in a value or a template is shown as text, never markup. A link goes only to
  `http`, `https` or `mailto`; any other loses its link and keeps its words. The plain text writes a link as
  "words (address)".
- **Languages:** the recipient's language, then the same language without its region (`ar` for `ar-SA`), then
  `DefaultLanguage` (`en`).

A package built on AbpNotify adds its templates the same way. The application's own wording of a key wins: register
a template under the same key.

## The log, and what admins see

The site admins' routes (`INotifyRights`, as for notices) are:

| Route | What it does |
|---|---|
| `GET api/notify/mail/settings` | How mail goes out. The password is never returned; `readOnly` when it's the configuration's. |
| `PUT api/notify/mail/settings` | Saves the settings. A new password takes the step-up. |
| `POST api/notify/mail/test` | Sends the test message (`mail.test`) to an address, once, and answers it as logged: sent, or failed with the server's error. |
| `GET api/notify/mail/log` | The log, newest first, 50 at a time (200 at most): by `status` (`queued`, `sent`, `failed`) and `q`, text in the address, name, subject or subject's key. |
| `GET api/notify/mail/log/{id}` | One message, with its bodies as the person got them. |
| `POST api/notify/mail/log/{id}/retry` | Tries a queued or failed message again now. Refused for one sent, one that came in, or a secret. |

The test message is the package's, in English and Arabic. An application that wants its own wording registers a
template with the key `mail.test` (`NotifyMailTemplates.Test`). Its model has `from` (the name mail goes out under)
and `now` (when it was sent: a UTC time, which the package's renderer writes in the recipient's time zone).

**How long the log keeps a message:** the worker removes messages older than `Mail:KeepDays` (180 by default; 0 keeps
them all), once an hour. It never removes one still waiting, or one of anyone under a legal hold (`INotifyMailHolds`,
by account or address). With `PruneLog` off, it leaves the log to another job.

## Guard's mail (`AbpNotify.Guard`)

`AbpNotifyGuardModule` replaces Guard's own messenger, which only writes to a pickup folder:

- **Guard's messages go through the outbox:** by email, and, for a code, by any channel that reaches the person one by
  one and carries short messages (SMS, WhatsApp, a chat). Guard lists the person's verified addresses on those
  channels as ways to reach them.
- **Guard's texts become templates,** in English and Arabic, worded as `GuardOptions.Texts` words them. A template the
  application registers under the same key wins. A link or a code is a secret.
- **The log in Guard's data map:** the store `notify.mail-log` (`NotifyGuardOptions.Store`), with its export, its
  erasure, and the retention rule `mail-log` (180 days by default, which a site admin changes). Erasing a person fails
  their waiting messages, removes who their messages went to and what they said, and puts the pseudonym where others'
  messages named them. Guard's retention sweeps the log on the rule's period and spares people under a legal hold, so
  the worker's own prune is off. `mail_settings` is marked as holding nothing about people.
- **Legal holds** are Guard's (`IPersonalDataHolds`, through `GuardMailHolds`): the same people Guard's own sweeps
  spare.

An application that keeps its own data map of the log sets `NotifyGuardOptions.PersonalData` to `false`. The log then
declares nothing in Guard's map, and the worker prunes it after `Mail:KeepDays`, still sparing legal holds.

## Moving an application's own mail onto AbpNotify

An application that kept its own mail settings and log can keep them, with these settings:

- **Its tables and columns:** `ConfigureNotifyMail(schema, new NotifyColumns(...))` names the columns its log had for
  the scope, subject and subject's key. The tables are `mail_settings` and `mail_log`; rename them in your migration if
  yours differ.
- **Its stored password:** set `PasswordPurpose` to the Data Protection purpose it protected the password with, or the
  password can't be read.
- **Its old secrets:** list the text its log kept for a secret in `FormerSecretPlaceholders`, so those messages are
  still known as secrets and never sent again.
- **Its names:** `DefaultFromName` (the sender's name when none is saved), `PublicUrlSetting` (the setting holding the
  site's address, whose host is the domain of Message-IDs when there's no sender address), and `DataRootSetting`.

## Options

`NotifyMailOptions`, through `AddNotifyMail(o => ...)`:

| Option | Default | What it is |
|---|---|---|
| `PasswordPurpose` | `AbpNotify.Mail.Smtp` | The Data Protection purpose the SMTP password is kept under. |
| `ConfigurationSection` | `Mail` | The section mail's settings are read from. |
| `SettingsInConfiguration` | `false` | The SMTP settings are the configuration's (`{Section}:Smtp`), read-only. |
| `DefaultFromName` | `this server` | The sender's name when none is saved. |
| `DefaultFromAddress` | `notify@localhost` | The sender's address when none is saved (the pickup folder). |
| `PublicUrlSetting` | none | The setting holding the site's address, for Message-IDs' domain. |
| `DefaultDomain` | `localhost` | Message-IDs' domain without a sender address or site address. |
| `DataRootSetting` | none | The setting holding a development server's data folder. |
| `SecretPlaceholder` | `(A one-time code. Its text isn't kept.)` | What the log keeps of a secret's text. |
| `FormerSecretPlaceholders` | empty | What the log kept before, still a secret's. |
| `PruneLog` | `true` | Whether the worker removes messages past `{Section}:KeepDays`. Off with `AbpNotify.Guard`'s personal data. |

Configuration: `Mail:Disabled`, `Mail:PickupFolder`, `Mail:KeepDays`, and `Mail:Smtp:*` with `SettingsInConfiguration`.
