# Changelog

All notable changes to AbpGuard (Toda.Guard until 0.1.0) are written here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the packages follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html): before 1.0, a minor version may
change the API.

## [0.17.1] - 2026-12-01

### Fixed

- **ABP's current user is Guard's account.** Guard names the account in `sub` and its username in `name`; ABP's
  `ICurrentUser` reads `AbpClaimTypes.UserId` and `UserName`, which pointed elsewhere, so in a Guard host it had no id
  and no name. A host's code or a package that asks ABP who's calling (a backup's download link for the admin who
  asked, a webhook's maker) then saw no one, and a link meant for one admin was every admin's. `AbpGuardModule` now sets
  both in `PreConfigureServices`; a host that names them otherwise sets its own after.

## [0.17.0] - 2026-12-01

### Added

- **Guard's own proof of work on sign-up** ([docs/proof-of-work.md](docs/proof-of-work.md)): a CAPTCHA with no third
  party, in ALTCHA's shape. `Guard:ProofOfWork:SignUp` turns it on (off by default, read on each request), with
  `MaxNumber`, `Minutes`, `KeyName` and `Provider`. `GET api/guard/signup/captcha` gives the page its challenge
  (`SignUpChallenge`: `provider`, `prompt`, `scriptUrl`, `siteKey`, `data`), or no content when the site asks none.
  Each answer counts once on any server, through `IGuardRateLimits`. `ISignUpChallenges.ChallengeAsync` is new, with a
  default that gives none, so a host's own challenges build as before. `ProofOfWork` and `ProofOfWorkSignUpChallenges`
  are public for a host that wants them elsewhere.
- **The site's own keys** (`IGuardSiteKeys`): named keys every server reads alike, by default in `guard.site_keys` (a
  new table, migration `SiteKeys`) under Data Protection. A host that keeps such keys already gives its own.

## [0.16.0] - 2026-12-01

### Added

- **The sign-in page's look** (`api/guard/sign-in`, [docs/sign-in-look.md](docs/sign-in-look.md)): a layout (split, card
  or plain), the image's side and focus, an image and a logo, a headline and a line under it by language, a brand colour
  and a background. Anyone reads it and the pictures it names; site admins save it and upload its pictures. Two seams:
  `ISignInLookStore` (by default `guard.sign_in_look`, a new table) and `ISignInPictures` (by default none kept: the host
  gives its picture store). Saving the look takes the `security` step-up; uploading a picture, which no one sees until a
  look names it, doesn't.

## [0.15.1] - 2026-12-01

### Fixed

- **The test message says when it was sent** (`POST api/notify/mail/test`). Its `now` is the time itself, no longer
  text, so an application's own engine formats it (a Liquid `date` filter wrote nothing for text). AbpNotify's own
  renderer writes a time (`DateTime`, `DateTimeOffset`) in the recipient's time zone, `yyyy-MM-dd HH:mm`, and its test
  message names the zone.

## [0.15.0] - 2026-12-01

### Changed

- **`IGuardRateLimits` moved to AbpGuard.Contracts.** Its namespace (`AbpGuard`) and members are unchanged, and
  AbpGuard forwards the type, so code built against 0.14.0 and before keeps working. A host's own code can now count with
  the site's limits by referencing the contracts alone; the default (`PostgresGuardRateLimits`) stays in AbpGuard.

## [0.14.0] - 2026-11-30

### Added

- **Templates** (`AbpTemplates`, `AbpTemplates.HttpApi`, `AbpTemplates.Notify`; [docs/templates.md](docs/templates.md)):
  - sandboxed Liquid (no files, no reflection, capped steps, recursion and output) over Markdown, whose values are
    escaped so they can't change a message's structure; HTML for documents, whose values (and `raw`) are escaped;
  - message templates registered in code (`AbpTemplatesOptions.Add`), with texts that admins word for the site or a
    scope, layered over the built-in ones language by language, checked before they're kept (the site's languages, a
    mail's subject, parsing and rendering with the sample), and previewed;
  - document templates, the site's or a scope's: HTML, CSS, a JSON Schema for the data and a sample, filled in a page
    that loads and runs nothing, and made into PDFs through Gotenberg (`Templates:Documents:Gotenberg:Url`);
  - seams: `ITemplateLanguages`, `ITemplateSite` (time zone, globals), `ITemplateAudit`, and `ITemplateRights` for the
    API (`api/templates`, `docs/openapi/abptemplates.json`);
  - `AbpTemplates.Notify`: AbpNotify's outbox renders through AbpTemplates, keeping its contract (the reader's language,
    then without its region, then the default; a missing or broken template fails the message with its reason; secrets
    per template), with the templates registered for AbpNotify's renderer in the catalog.
  - The tables' names and the scope's column are the application's (`ConfigureTemplates(schema, tables, scopeColumn)`),
    so tables made before keep theirs.

## [0.13.0] - 2026-11-30

### Added

- **API documents for AbpNotify and AbpConnections**: `docs/openapi/abpnotify.json` (`api/notify`: mail settings, the
  mail log, notices, people's channels and devices, teams' channel targets) and `docs/openapi/abpconnections.json`
  (`api/connections`), beside `abpguard.json`. Screens generate their types from them (`@abpjs/ui`'s notify and
  connections areas). A host test keeps them in step with the API and the version, as it does Guard's.
- **Service clients in Guard's administration** (`api/guard/service-accounts/{id}/clients`, docs/service-clients.md):
  a site admin lists a service account's clients, makes one (its secret shown once), gives one a new secret
  (`overlapHours`, 0 to 168, for how long the old one keeps working), ends the previous secret, holds, unlocks and
  deletes one. A client that isn't the account's answers 404.
  - Only making a client or a secret needs `Guard:Features:ServiceClients` on, so a site that turns it off still lists,
    holds, unlocks and deletes what it made.
  - Only what gives access (making a client, a new secret, unlocking) takes the `service-accounts` step-up. Holding,
    ending a previous secret and deleting are the safe direction and take none.
- **A hold** (`IServiceClients.LockAsync(clientId, until)`, `POST …/clients/{clientId}/lock`): a reversible pause, in the
  future and at most a year away, that keeps every address out and stops the client's live tokens at once. Audited as
  `service-client.held`, apart from `service-client.locked` (wrong secrets locking an address).
- **A server's check of its own secret** (`IServiceClients.CheckSecretAsync(clientId, secret)`, docs/service-clients.md
  "A server acting on its own credentials"): for a host's endpoints where the server holding a client acts on it (a new
  secret, ending its link). Such an endpoint proves the secret, never a token, so a leaked token can't mint a secret.
  It is checked as at the token endpoint: the switch, the address's blocks and locks, a hold, the account, and both
  secrets within the overlap. A failure counts against the address. The answer says when the previous secret matched,
  so a host can keep a new secret to the holder of the current one.

### Changed

- **Unlocking a service client** (`IServiceClients.UnlockAsync`) also lets back in each address that wrong secrets
  locked out of it, found from its `service-client.locked` entries within the lockout; the `service-client.unlocked`
  entry names them (`addresses`) and says whether a hold ended (`held`). Before, it ended only a deliberate lock.
- **`IServiceClients` has new members, `LockAsync` and `CheckSecretAsync`:** a host's own implementation or stand-in
  adds them.

### Fixed

- **The OAuth consent page's `{lang}`** (`Guard:Pages:Consent`, as `/{lang}/oauth/consent`) is filled in with the
  person's language (the web's language cookie, else the request's, when the site has it; else the site's first), as a
  mailed link's is. It was sent as written.
- **Deleting an OAuth app** (`OAuthApps.DeleteAsync`) in a request that had read one of its tokens failed with
  OpenIddict's `ConcurrencyException` when another request had changed that token meanwhile. The app's tokens and
  permissions now go first, in the database, and the request's stale copies are forgotten, as a service client's
  delete already did.

## [0.12.0] - 2026-11-30

### Added

- **Mail and an outbox in AbpNotify** (`AddNotifyMail`, opt-in; design and set-up: `docs/notify-mail.md`). The host maps
  `mail_settings` and `mail_log` in its own context (`ConfigureNotifyMail`, `INotifyMailDbContext`) and gets:
  - **The mail server's settings** (`MailSender`): SMTP through MailKit, a pickup folder of `.eml` files, or off;
    `Mail:Disabled` switches SMTP off for the server. The password is kept under the host's Data Protection purpose, and
    a new one takes the host's step-up (`INotifyMailStepUp`), refused without one. `SettingsInConfiguration` reads them
    from `Mail:Smtp`, read-only.
  - **The outbox** as the `INotifyMessenger`. Each recipient's copy (a person, a group through `INotifyGroups`, or an
    address) is rendered in their language, logged, then delivered on any channel. A failed delivery is retried after
    1, 5 and 15 minutes, 1 and 4 hours, claimed so two servers never both send it (`INotifyOutboxBroadcast` wakes the
    others). A secret (a code or a link) is delivered once from memory, its text never kept and never retried.
  - **A renderer** (`NotifyTemplateRenderer`) for the templates in `NotifyTemplateOptions`, until the host registers
    its own `INotifyTemplates`. It handles `{{ a.b }}` placeholders and safe Markdown (HTML as text; links only http,
    https and mailto), with languages falling back to the region-less one, then English.
  - **The log**, kept `Mail:KeepDays` (180), sparing legal holds (`INotifyMailHolds`). `NotifyMailLog` lists, searches
    and shows it.
  - **Routes for site admins** under `api/notify/mail` (`INotifyRights`): the settings, a test message (`mail.test`,
    in English and Arabic unless the host words its own), the log, a message, and a retry. Without `AddNotifyMail`, they
    answer 404.
- **`AbpNotify.Guard`**, a new package: Guard's messages through the outbox, replacing Guard's pickup-folder messenger.
  - By email, and for a code by the person's verified channels that carry short messages.
  - Guard's texts become templates in English and Arabic; the host's wording of a key wins, and a link or a code is a
    secret.
  - The log is in Guard's data map (store `notify.mail-log`, retention rule `mail-log`, 180 days), with its export,
    erasure and a sweep that spares legal holds. The worker's own prune is then off. A host keeping its own sets
    `NotifyGuardOptions.PersonalData = false`.
- **The messenger's contract grew** (`AbpNotify.Contracts`, additive only):
  - `NotifyRecipient.Group`;
  - on `NotifyMessage`: `Language`, `TimeZone`, `Retry` (true by default), `ReplyTo`, `TagReplyTo` and `Thread`.

### Upgrading

- **Nothing changes until a host opts in.** Without `AddNotifyMail` (or `AbpNotifyGuardModule`), AbpNotify works as in
  0.11.0: the application's own `INotifyMessenger` sends, and `api/notify/mail` answers 404.
- **To opt in** (`docs/notify-mail.md`): call `AddNotifyMail`, have your context implement `INotifyMailDbContext` and call
  `ConfigureNotifyMail` in its model, `ReplaceDbContext<INotifyMailDbContext>()`, and add a migration for `mail_settings`
  and `mail_log` (AbpNotify ships no migrations). Register an `INotifyMailStepUp`, or a new SMTP password is refused.
  The outbox becomes the `INotifyMessenger`; a host keeping its own messenger registers it after `AddNotifyMail`, as the
  last registration wins.
- **`AbpNotifyGuardModule` replaces Guard's messenger,** which wrote only to a pickup folder, and puts the message log in
  Guard's data map (store `notify.mail-log`, retention rule `mail-log`, 180 days). An application that declares its own
  sets `NotifyGuardOptions.PersonalData = false`.
- **`NotifyMailOptions.PruneLog`:** the outbox's worker removes messages past `Mail:KeepDays`, sparing legal holds. It's
  off while AbpNotify.Guard's personal data is on, so Guard's retention period is the only one. A host whose own job
  keeps the log turns it off too.

## [0.11.0] - 2026-11-30

### Added

- **Service clients** (off by default: `Guard:Features:ServiceClients`, docs/service-clients.md): OAuth client
  credentials bound to a service account, for a server that acts as that account for as long as a link lasts.
  `POST /connect/token` with `grant_type=client_credentials` gives a 10-minute access token
  (`Guard:ServiceClients:TokenMinutes`, 5-60), with no refresh or id token. It carries the client's read or write access
  and its resource and tool limits in the claims the acting context already reads, and `amr` `client`, so it never
  passes a step-up. A host makes, lists and deletes clients, and replaces a secret with an overlap (a day by default,
  zero to 7), through `IServiceClients`; `ServiceClientChangedEto` tells it of changes. Secrets (`gss_…`) are kept only
  as SHA-256 and shown once; client IDs are `svc_…`. 60 tokens an hour per client, counted across servers. Wrong
  secrets lock out the address that sent them, not the client, and count toward the sign-in limit by address.
  Deactivating, locking or erasing the account stops its clients' tokens at once; a merge deletes the merged account's
  clients. Guard's admin endpoints for them, their OpenAPI and an @abpjs/ui panel come in a later release.
- **People to add to a scope** (`GET api/guard/scopes/{scopeKey}/members/candidates?search=&type=`): for whoever may change
  the scope's members (the host's `AccessAsync` with `Edit`, or a site admin), so a project's or a unit's managers who
  aren't site admins can pick people and groups. Active accounts (not deactivated or locked by an admin, not merged or
  erased, no service accounts but agents; a sign-in lockout hides no one)
  by username, names or the whole email address, never an address in return; groups by name; from two characters as a
  person counts them; 20 of each, exact matches first; only the kinds some role the caller may give is offered to.
  `IScopeMembership.FilterCandidatesAsync` lets the host narrow them (all by default). 60 searches a minute for each
  caller, then 429.
- **`IPersonalDataHolds`** (AbpGuard.Contracts): the accounts and addresses under a legal hold in force (not released,
  its end still to come). A module's or plugin's retention sweeper asks it and leaves what's theirs; Guard's own do.

### Fixed

- **Retention keeps what a legal hold holds.** A hold stopped erasure but not the daily sweeps: the security log's prune
  now keeps events done by, as or to a held account, and the consent addresses and unconfirmed sign-ups sweeps leave a
  held account's or address's rows, until the hold is released or ends. Expired app tokens are still pruned (the
  security log keeps the sign-ins they stood for).
- **A strong step-up's message names only the ways the person has:** "Confirm it's you with your passkey." for someone
  with only a passkey, "…with your authenticator app." (or "…your password and authenticator app.") for someone with
  only the app; both, as before, for someone with both. The error's data (`methods`, `appCodeAlone`) is unchanged.

### Upgrading

- **Migrations**, run by the usual migrate at start: `guard.service_clients` (`ServiceClients`, then
  `ServiceClientAddressLocks`), and an index on `oidc_tokens (ApplicationId, CreationDate)` through OpenIddict's context
  (`ServiceClientTokens`).
- **Service clients' switch:** turning `Guard:Features:ServiceClients` on takes a restart (the grant type is read at
  start; until then the discovery document doesn't name `client_credentials`); turning it off acts at once.
- **`amr` `client`:** a host with its own `amr` checks sees `client`, and no `pwd` or `mfa`, on a service client's token.
- **Behind a proxy**, a service client's address lock uses `RemoteIpAddress`: set forwarded headers, as sign-in's rate
  limit already needs.
- **Start check:** `Guard:ServiceClients:TokenMinutes` outside 5-60, `TokensPerHour` below 1, or `Overlap` outside 0-7
  days stops the site from starting.
- **New audit types:** `service-client.created`, `.secret`, `.previous-secret-ended`, `.unlocked`, `.deleted`,
  `.first-token`, `.previous-secret-used`, `.new-address`, `.locked`, `.rate-limited`.
- **Personal data:** `guard.service_clients` is in the data map with the sign-in secrets.
- **Legal holds** now also stop retention: a host's own `IPersonalDataSweeper` should ask `IPersonalDataHolds` and leave
  what's held.

## [0.10.0] - 2026-11-29

### Added

- **A scope's members** (`api/guard/scopes/{scopeKey}/members`, `IScopeMembership`): a project's, a unit's or a team's
  people, kept as grants on its scope key, listed, given a role (an account, a group, or anonymous visitors, who need no
  id), changed (a new role or end is a new grant, in one step; the end stays unless given) and taken back. The host finds
  the scope (its grants' scope, its name in the reader's language, the roles it offers and to whom, a role's name and
  description when it names them), says who may read and change the members and which roles each may give (`Gives`, which
  AbpGuard holds to on every write: a role given, changed from or to, taken back), and may refuse a change before
  anything is written (409, `member_refused`). Its `AppliedAsync` runs inside each write's unit of work, after the grant,
  so a throw there undoes it; its `DetailsAsync` adds the host's details to each row. Site admins may always read,
  change and give every role. Writes are a step-up of the new category `members`, and in the security log as grants are.
  A repeat of a role already held answers that member, and with details changes them. Design: `docs/scope-members.md`.
- **Passkeys from a phone app** (`Guard:Passkeys:AppOrigins`): an Android app's origin
  (`android:apk-key-hash:` and its signing certificate's SHA-256 in base64url) is taken beside the site's own origins, never
  instead of them, so the site's passkeys answer in its own app. The relying party stays the site's domain, and the site
  must also say the app is its own (Digital Asset Links, which the host serves). An entry of another shape is left out and
  logged at start-up.
- **The phone app's strong step-up.** The refresh grant's step-up, until now the host's web app's alone, is the host's
  phone app's too (`Clients.Mobile`), and takes a passkey alone: `step_up_method=passkey` with `step_up_credential`, the
  device's answer to options from `POST api/guard/session/step-up/options`, which the phone app's sign-in now asks with
  its token (the challenge belongs to that sign-in, good once, for five minutes). The answer is fresh tokens, strong from
  now on. A refused passkey is `second_factor_failed`; too many tries end the sign-in (`session_ended`).
- **A list's export as the reader asks for it** (`GET accounts/export`, `GET groups/export`, `GuardExportInput`):
  `columns`, the list's ids in order (accounts: `username`, `displayName`, `email`, `directory`, `status`, `lastSignIn`,
  `createdAt`; groups: `name`, `kind`, `description`, `directory`, `source`, `members`, `memberGroups`); `headers`, each
  column's in the reader's language (a blank one is the column's own), both as repeated parameters; and `separator`,
  `comma`, `semicolon` or `tab`. Without them a file is the one 0.9 wrote. A column the list doesn't have or asked twice,
  headers that don't pair with the columns, one over 200 characters, or another separator is a validation error (400).
  The security log keeps the columns and the separator.
- **What a person does from their own account page:**
  - `POST me/emails/{id}/resend` mails the link again for an address still waiting for it. It counts with adding one,
    by the address too; a confirmed address is refused.
  - `POST me/tokens/{id}/regenerate` gives one of the person's tokens a new secret, shown once: a new token with its
    name, access, projects and tools takes its place, and the old one is revoked at once. It takes the step-up making
    one does; `days` is the new token's life, else the old one's, up to the site's limit. A revoked token can't be
    (`token_revoked`). Logged as `token.regenerated`, beside the token made and the one revoked.
  - `DELETE me/erasure-request` takes back the person's waiting erasure request: its state is `withdrawn` (new), it's
    logged as `privacy.erasure.withdrawn`, and they may ask again. One an admin started can't be (`erasure_started`).
  - `GET me/apps` gives each app's `lastUsedAt`: when it last got a token under the person's permission (each sign-in
    and refresh issues one), null once none is kept.
- **`IServiceAccounts.DeactivateAsync` and `ActivateAsync`:** the host switches a service account off and on again
  without HTTP, an agent's included (a retired agent, say), as the admin page deactivates a person. It's Inactive until
  activated; what's signed in as it ends, and its tokens stop with it, working again once it's activated unless they
  were revoked. Audited as whoever the host acts for, and told as an account changed. Refused for a person's account
  and for one merged or erased. There's no deleting one: what it did keeps its name.
- **AbpNotify**, on AbpConnections: notices as each person chose (now, gathered after a burst, in an hourly or daily
  digest, never in their quiet hours), each claimed before it's sent so two servers never send it twice, and by a chat
  channel first with mail when chat can't reach the person; an inbox, read and unread; people's addresses on channels,
  a typed one verified with a code sent once as a secret (kept protected, five an hour and ten a day at most, the
  verified address working until the new one is); phones and push through Firebase Cloud Messaging (the `fcm`
  connection kind); Slack and Teams (the `slack` and `teams` kinds) for people and for teams' channels, which post once
  per event and keep their connection from being removed. The tables live in the host's own context
  (`ConfigureNotify`, `INotifyDbContext`), under the names it gives them. The host renders and sends
  (`INotifyMessenger`), and gives its people (`INotifyPeople`), its digest's model (`INoticeDigests`) and its mail
  channel; what a push carries is `IPushMessages` (`PlainPushMessages` by default).
- **AbpNotify.Contracts**: the channel contract (`INotifyChannel`, `IPersonalNotifyChannel`, `NotifyDelivery`,
  `INotifyAddresses`) and the messenger, with nothing but .NET, so a plugin that adds a channel takes only this.
- **AbpNotify.HttpApi**: `api/notify`, each person's inbox, choices, addresses and phones; the site's sending settings,
  the channels and teams' channels for whoever `INotifyRights` allows (site admins by default).

### Security

- **A token claim that isn't an id limits the request to nothing.** `ActingContext` read a `guard_token` claim it couldn't
  parse as no token at all, so the request carried every right of its account. Now it's a token limited to nothing:
  read-only, in no resource (`TokenProjects` empty), with no tool (`TokenTools` empty), and no step-up (`TokenId` is
  `Guid.Empty`). Guard's own tokens always carry an id; this closes the gap for any other issuer of that claim.

## [0.9.1] - 2026-11-21

### Fixed

- A merge hands the people the merged account invited to the survivor (`accounts.InvitedBy`), as it does the addresses
  and tokens it added. 0.9.0 left them naming the merged account.

## [0.9.0] - 2026-11-21

The people actions a site's admin screens need: deactivating someone who left, deleting an account nobody used,
mailing a link to choose a password, invitations, giving anonymous visitors a role in a place the host lists, and lists
that filter by directory, group with true totals and export. One migration (`PeopleActions`: three columns on
`guard.accounts`, all defaulted); run it as every Guard migration is run. AbpConnections moves to 0.9.0 with the other
packages, unchanged.

### Added

- **Deactivate and activate:** `POST /accounts/{id}/deactivate` and `/activate` (strong step-up, as lock). A deactivated
  account is Inactive whatever its directory says, its reason "Deactivated in {product}", until activated; its sessions
  end as a lock's do, and its tokens stop with it. Lock is a hold on someone still here; deactivate is someone who left.
  Refused on yourself and on an agent's account (paused its own way); a site admin's only by a site admin.
- **Delete an unused account:** `DELETE /accounts/{id}`, only for an account that never signed in, that no directory but
  Guard's own keeps, that took no part in a merge, isn't a service account, and that nothing in the host or its plugins
  holds: what a merge would move is asked of every `IAccountMergeParticipant` (with `Guid.Empty` as the survivor), and
  more of any new `IAccountUsage`. Its groups, roles, addresses and factors go with it; the security log keeps
  `account.deleted`. Anything else is a 409 (`account_signed_in`, `account_synced`, `account_in_use` with the counts that
  hold it, or a foreign key the host's database still has): deactivate it instead, since history that names an account
  would read as an unknown person. Deleting is also how an invitation is cancelled.
- **An admin's password link:** `POST /accounts/{id}/password-reset` mails the person a link to choose a new password
  (mail kind `guard.password-set`), for an account whose directory Guard keeps; the current password works until then.
  The link is the self-service reset's, single use, and works `Passwords:AdminResetHours` (24). 409 `no_email` or
  `not_internal`.
- **Invitations:** `POST /accounts/invitations` (at most 50 people a call): each gets an account in an internal directory
  with no password, a username from the address made unique, and a link to choose one (mail kind `guard.invitation`),
  which works `Passwords:InvitationDays` (7). An address someone has, one listed twice or one that isn't an address is
  refused for that row alone. `POST /accounts/{id}/invitation` sends it again; every link sent works until a password is
  set. `AccountDto.invited` is true until they first sign in.
- **A role for anonymous visitors in a place:** a host lists its places and the roles that suit each through
  `IGrantScopeCatalog` (purpose `anonymous`); `GET /anonymous/places` lists them, `POST /anonymous` gives one and
  `PUT /anonymous/{grantId}` changes its role in one step (Roles step-up). A role is given only when each of its allow
  rules keeps to the place: the place's `${grant.*}` at the top of its conditions (never only under `$or`, `$nor` or
  `$not`), only subjects the place opens, never Guard's own (people, groups, directories, roles) or `all`, never
  `manage`; 409 `role_given_to_anonymous` otherwise. `AnonymousGrantDto` gains `code` and `roleId`;
  `GrantScopeLabel.Code` is new.
- **Lists:** `GET /accounts/page` takes `DirectoryId`, sorts by `directory`, and both it and `GET /groups/page` take
  `GroupBy` (`status`/`directory`, `kind`/`directory`): the rows come sorted by the group, and `groups` holds every
  group's total under the same filters. `GET /accounts/export` and `GET /groups/export` give the same rows as CSV (at
  most 100,000; UTF-8 with a byte-order mark; a cell that starts like a formula behind a `'`), after the Exports step-up,
  each export in the security log with its filters and row count.
- `AccountCanDto` gains `deactivate`, `activate`, `resetPassword` and `delete`; `AccountDto` gains `invited` and
  `createdAt`.
- `Guard:Passwords`: `MinLength` (10, never under 8), `MaxLength` (200), `AdminResetHours`, `InvitationDays`; every
  place that takes a password checks the one rule, and `GET /password/policy` tells screens it.
- Error codes answered 409: `Guard:Conflict` and the ones above.

### Changed

- The pages' type is `GuardPagedResultDto<T>`, ABP's page with `groups`; its JSON is the same when a list isn't grouped.
- An anonymous grant whose role a host later changed so that a rule no longer keeps to its place keeps only its deny
  rules, and Guard logs it, until the role or the grant is fixed.
- A reset link that doesn't work says so without naming an hour, since an admin's and an invitation's last longer.

## [0.8.3] - 2026-11-20

Two additions for the people screens in @abpjs/ui. Nothing to migrate. AbpConnections is unchanged and moves to 0.8.3
with the other packages.

### Added

- `SignUpSettingsDto.directories` (`{ id, name }[]`): the directories sign-ups may go to, the active internal ones in the
  site's order, so a screen offers them without `GET /directories`, which needs the Directories feature.
- `GroupDto.system`: true for Guard's own groups (the admins and everyone), which can be renamed but not deleted.

## [0.8.2] - 2026-11-16

0.8.1's release in full, and an account's `can` flags. 0.8.1 reached nuget.org only in part (AbpGuard, AbpGuard.HttpApi
and AbpGuard.Contracts; AbpGuard.Acting and AbpConnections were refused before nuget.org's policy covered the new IDs),
and its rerun was stopped by the release check. 0.8.2 publishes every package. Nothing to migrate. Use 0.8.2, not 0.8.0
or 0.8.1.

### Added

- `AccountDetailDto.can` (`AccountCanDto`): what the caller may do to the account (`update`, `lock`, `unlock`, `merge`,
  `resetSecondFactor`, `erase`, `exportData`), by the same rules its actions check: the caller's ability against the
  account (a helpdesk scoped to some directories), only a site admin acting on another site admin, an account with
  roles or groups of its own merged only by an admin, and the features that are on. A screen shows only the buttons
  that would work; rights, not state.

### Fixed

- The release check's `--unpublished` asks nuget.org about every package, not AbpGuard alone: a version every package
  has must be bumped, and one only some have is a partial publish that a rerun of the tag finishes (the push skips
  what's there).

## [0.8.1] - 2026-11-16

Published only in part: AbpGuard, AbpGuard.HttpApi and AbpGuard.Contracts. Use 0.8.2.

0.8.0's release in full. 0.8.0 reached nuget.org only in part (AbpGuard.Contracts): nuget.org refused the first new
package, so AbpGuard, its other packages and AbpConnections weren't published. 0.8.1 publishes them all, with 0.8.0's
changes below and these. Nothing to migrate. Use 0.8.1, not 0.8.0.

### Added

- `docs/openapi/abpguard.json`: the OpenAPI document of AbpGuard.HttpApi's actions, served by the sample at
  `/openapi/abpguard.json`, for screens to generate their types from. A host test keeps it current
  (`ABP_GUARD_UPDATE_OPENAPI=1` writes it).

### Fixed

- `AbpGuardModule.Version` said 0.7.0 through 0.7.1 and 0.8.0; it says the packages' version again, and
  `scripts/check-release.sh` checks the two agree.

## [0.8.0] - 2026-11-16

Published only in part: AbpGuard.Contracts alone reached nuget.org. Use 0.8.1.

Two new packages, `AbpConnections` and `AbpConnections.HttpApi`: connections to outside systems, which an application
had to write itself. AbpGuard's own packages come out at 0.8.0 unchanged. Nothing to migrate in Guard's database; a host that adds
connections makes their two tables in its own migrations.

### Added

- **`AbpConnections`**, connections to outside systems for any ABP application, with or without the rest of Guard:
  - The model for the host's own context (`IConnectionsDbContext`, `ConfigureConnections(schema, scopeColumn)`): the
    tables `connections` and `connection_accounts`, a connection at site scope or in one of the host's scopes.
  - `ConnectionManager`: made, changed, tested and removed; secrets encrypted with Data Protection
    (`ConnectionsOptions.SecretsPurpose`), never shown again, and a blank secret keeps the stored one; OAuth 2.0 sign-in
    with the authorization code and PKCE, its state only its starter can finish within `SignInTime`; once for everyone
    or by each person with their own account (`EachPerson`, `ForPersonAsync`, `PersonNotSignedInException`); an access
    token refreshed one at a time for each connection on every server, a refused refresh ending the sign-in and an
    unanswered one keeping it.
  - The seams: `IConnectionKind` (and `IConnectionSignInPreparer` for one that must find out how to sign in, such as an
    MCP server), `IConnectionKinds` for kinds that come and go, `IConnectionUses`, `IConnectionLocks` (ABP's
    distributed lock by default), and `ISecurityAudit` (Guard's security log with `AbpGuardModule`; nothing otherwise).
  - The outbound guard: `RefusePrivateAddresses()` on any HTTP client refuses private and loopback addresses unless
    `Network:AllowedPrivateHosts` lists them, and only the hosts in `Network:AllowedHosts` when it lists any;
    `OutboundGuard.Caller` names the application in the refusal. The `Connections` client has it.
- **`AbpConnections.HttpApi`**, `api/connections`: the kinds, a scope's connections (`?scopeId=`), a test, sign-in and
  its return (`complete`), sign-out, and each person's own sign-ins (`mine`). Who manages a scope's connections is
  `IConnectionRights`: by default, site admins manage the site's; without `AbpGuardModule`'s admins policy, no one does
  until the host registers its own (a 403 that says so, not a 500).

### Security

- **The `secrets` step-up covers everything that could hand a secret or a sign-in to someone else**, not only setting a
  secret. Changing any setting of a connection that holds a secret or a sign-in takes it, since a new address would
  receive the stored key or tokens on the next test or refresh (`ConnectionManager.ChangeNeedsStepUpAsync`). Signing a
  connection in for everyone takes it too, since that replaces the account everyone's calls go through, and so does
  removing one. An application that kept its own copy of this code and asked the step-up only when a secret was set
  should ask it as the API here does.
- **A change that moves where a connection signs in ends its sign-ins:** another provider address, client or resource
  clears its tokens and every person's own, so no refresh token goes to another provider. A kind that finds out how to
  sign in (`IConnectionSignInPreparer`) signs in again after any change to its settings or secrets.

## [0.7.1] - 2026-11-14

An authenticator app's code alone is a strong step-up, as the operator may choose. No migration.

### Added

- **`Guard:StepUp:AppCodeAlone`** (environment `Guard__StepUp__AppCodeAlone`), on by default: the app's code alone
  steps up at either level, a strong one (the session already proved the password; the code proves the device). Set to
  `false`, a step-up with the app asks the password too, as in 0.7.0. A sent or recovery code never steps up alone.
  - `POST session/step-up` takes `{ method: 'app', code }` with no password, and marks `authTime` and `strongAuthTime`,
    as a passkey does. The token endpoint's step-up takes `step_up_method=app` and `step_up_code` with no
    `step_up_password`.
  - Too many wrong codes alone (the sign-in's limit, ten in 15 minutes) end the session, as too many wrong passwords do:
    401 `session_ended`, and the refresh token is revoked. A step-up by someone whose account is no longer active ends it too.
  - `step_up_required`'s data says `appCodeAlone: true|false`, so a dialog shows the code alone or the password and the
    code. The strong message reads "Confirm it's you with your passkey or your authenticator app." when it's on.
  - The security settings show `stepUpAppCodeAlone`, read-only.
  - `StepUpMethods` has `AppCodeAlone`; its two-argument constructor stays, with it false.

## [0.7.0] - 2026-11-14

Passkeys, a strong step-up for the dangerous categories, and a rule that every site admin has a strong factor. Two
migrations, run at start as the others are: `Passkeys` (the tables `guard.passkeys` and `guard.passkey_challenges`,
the columns `sessions.StrongAuthTime`, `sessions.RecoveryAuthTime` and `session_handoffs.StrongAuthTime`) and
`AdminsStrongFactor` (`accounts.StrongFactorDueAt`).

### Added

- **Passkeys** (WebAuthn, with Fido2NetLib 4.3.2, MIT), a second factor beside the authenticator app: discoverable
  (`residentKey: 'required'`) and with user verification, as many as a person likes, each with its name, provider (from
  the AAGUIDs of the common password managers, platforms and security keys, kept in the package; null when unknown) and
  whether it's synced (`backedUp`). The options and answers are the browser's JSON
  (`PublicKeyCredentialCreationOptionsJSON`, `PublicKeyCredentialRequestOptionsJSON`, the credential's `toJSON()`):
  - `POST api/guard/me/passkeys/options`, `POST api/guard/me/passkeys` `{ name, credential }` (the factor, with
    `recoveryCodes` when it's the person's first), `PUT api/guard/me/passkeys/{id}` `{ name }`; removing is
    `DELETE api/guard/me/second-factors/{id}`.
  - A step-up with a passkey alone: `POST api/guard/session/step-up/options`, then `POST api/guard/session/step-up`
    `{ method: 'passkey', credential }`.
  - A sign-in's second step: `POST api/guard/session/second-step/options` `{ ticket }`, then
    `POST api/guard/session/second-factor` `{ ticket, method: 'passkey', credential }` (or the token endpoint's second
    step with the `credential` parameter).
  - Setting one up at sign-in: `POST api/guard/second-factor/enrol/passkey/options` `{ ticket }` and
    `POST api/guard/second-factor/enrol/passkey` `{ ticket, name, credential }`, beside the app.
  - Every challenge is good once, for five minutes, for the purpose and the web session (an app's sign-in, or the
    sign-in's ticket) that asked; options are 20 per session or ticket in five minutes. A refused answer (origin,
    relying party, challenge, user verification, signature, a signature count that went back) is `passkey_rejected`,
    and counts with wrong codes; the same device's passkey again is `passkey_exists`; asking a person with none to
    prove with one is `no_passkey`.
  - The relying party: `Guard:Passkeys:RpId`, `Guard:Passkeys:Origins` (a list, or comma-separated) and
    `Guard:Passkeys:RpName`, by default the host and origin of `Guard:PublicUrl` and the product's name.
- **Strong proofs:** beside `auth_time`, a session (a column) and a token (a claim) carry `strong_auth_time`: a sign-in
  whose second step was a passkey or the app, a step-up with a passkey, or the password and the app's code (the answer
  carries `authTime` and `strongAuthTime`). A sign-in with a recovery code carries `recovery_auth_time`, which counts as
  strong for setting up a new factor alone. `ActingContext.StrongAuthTime` and `RecoveryAuthTime` read them; the phone's
  handoff carries the strong one to its web view.
- **Step-up by category:** `[StepUp("roles")]`, `StepUpGuard.EnsureAsync("roles")`, and `StepUpGuard.EnsureAtAsync` for a
  level the code decides. A category is `strong` when `Guard:StepUp:Strong` (environment `Guard__StepUp__Strong`) lists
  it: a comma-separated list, `*` for every one, or `none`; by default `plugins, roles, security, accounts, directories,
  apps, service-accounts, admin-tokens, exports, backups, scripts, secrets, sites` (`StepUpCategories.DefaultStrong`). A strong
  one passes on `strong_auth_time` within the site's window, never on the password alone or with a sent or recovery code.
  `403 step_up_required`'s data gains `level`, `category` and `methods` (the person's ways, best first: `passkey`, `app`,
  `password`, `email`…); `403 strong_factor_required` (`data: { category }`) answers someone with no strong factor yet.
  `IStepUpLevels` decides (Guard's `GuardStepUpLevels`); with `Guard:TwoFactor:Disabled` no category is strong.
- **`IStepUpTokenPolicy`**: a host may let a personal access token through a category it names (by default none passes),
  for automation such as a publisher's CI.
- **The site admins' rule:** `Guard:Admins:RequireStrongFactor` (environment `Guard__Admins__RequireStrongFactor`, off by
  default) makes every site admin (whoever's roles can manage everything) have a passkey or the app, within
  `Guard:Admins:GraceHours` (48) of when Guard first sees them without one (a sign-in, or their session read). Past it,
  signing in asks them to set one up first; while it holds, their last strong factor can't be removed
  (`last_strong_factor`); an admin's reset of their factors starts their grace again. The security log has
  `account.strong-factor.grace`, `auth.strong-factor.enrol` and `account.strong-factor.set-up`.
- **Who must:** `GET api/guard/me` gains `strongFactor: { has, methods, requiredBy, overdue }`;
  `GET api/guard/me/second-factors` (and an admin's `GET api/guard/accounts/{id}/second-factors`) list passkeys beside the
  app, each with `strong`, and the person's `strong`, `requiredBy` and `overdue`. `GET api/guard/security/settings` gains
  `stepUpStrong` and `adminsStrongFactor: { required, graceHours, source: 'environment', variable }`, read-only.
- **An admin removes one of a person's factors** for a lost device: `DELETE api/guard/accounts/{id}/second-factors/{factorId}`
  (category `security`), as the reset is.
- **Notices:** every factor added or removed, by the person or an admin, or reset, is told to the person by mail where
  mail reaches them (`guard.second-factor-added`, `guard.second-factor-removed`, English and Arabic, which hosts may reword).
- **Personal data:** passkeys and their challenges are in the data map (`guard.sign-in-secrets`), a person's export
  (`passkeys`: name, provider, created, last used) and erasure.

### Changed

- **Guard's own marks name categories:** `accounts`, `roles` (roles, grants, groups and their members, merges, anonymous
  grants), `security` (security settings, retention, the security feed, sign-up, second-factor methods, a group's
  two-factor mode, an admin's reset or removal of someone's factors), `directories`, `apps`, `service-accounts`,
  `privacy` (exports of a person's data, erasures, holds, consent, the record of processing), `profile` (a person's own
  name and addresses), `factors`, `tokens`, and `admin-tokens` for a token a site admin makes. With the defaults, roles,
  groups, security settings, an admin's changes to someone's account (their password, addresses, name), directories,
  apps, service accounts and an admin's own tokens need a strong step-up.
- **A person's factors:** adding one needs a strong step-up once they have a strong factor (a password-level one for their
  first; a sign-in with a recovery code counts for adding alone); removing their last strong one needs a strong step-up.
  A group's `strong` mode takes a passkey as well as the app, and a sign-in's methods list `passkey` first.
- Removing the last factor while a group requires one is refused with the code `last_strong_factor`.
- `StepUpAttribute` takes a category (`Category`); `StepUpFilter` is made with one. `SecondFactorDto`,
  `MySecondFactorsDto`, `SecondStepPassed`, `SessionStepUpDto`, `SecuritySettingsDto` and `WebSessionInfo` gain members;
  `SecondFactors.PassAsync` takes a passkey's `credential`, `StepUpAsync` says whether a step-up was strong,
  `WebSessions.MarkSteppedUpAsync(id, strong)` marks a strong one, and `SecondFactors`' constructor takes `Passkeys`,
  `IGuardSiteDefaults` and `AdminsStrongFactor`.
- The token endpoint's tokens carry `strong_auth_time` after a second step with the app or a passkey, or a refresh's
  step-up with the app's code, and `recovery_auth_time` after a recovery code; a refresh keeps both.

### Upgrading

- Reference 0.7.0 of every AbpGuard package. The two migrations run at start (`GuardDatabase.MigrateAsync`).
- **Give passkeys the site's address:** `Guard:PublicUrl`, or `Guard:Passkeys:RpId` and `Guard:Passkeys:Origins`. Outside
  Development, without one, adding or using a passkey fails with an error that says what to set, and the start logs it.
  A site moved to a new address keeps its passkeys only while the old origin stays in `Guard:Passkeys:Origins`.
- **Decide the strong categories before the upgrade reaches people:** with the defaults, an admin with no passkey or
  authenticator app can't change roles, groups, security settings, directories, apps or service accounts until they set
  one up (`strong_factor_required`); their first factor needs only a password-level step-up. Set
  `Guard__StepUp__Strong=none` to keep every step-up at the password level while your admins set theirs up, or list your
  own categories.
- **Name your own marks' categories:** `[StepUp("plugins")]`, `EnsureAsync("backups")`, and list any of your own you want
  strong in `Guard:StepUp:Strong`. A mark without one still compiles and stays at the password level (strong only under
  `*`). A host that needs a token through a mark registers an `IStepUpTokenPolicy`.
- **Your step-up prompt** reads `error.data.level` and `methods`: at `strong`, offer a passkey
  (`session/step-up/options`, then `{ method: 'passkey', credential }`) or the password with the app's code; on
  `strong_factor_required`, offer to set one up. Recovery and sent codes never pass a strong category.
- **The site admins' rule** is off until you turn it on: `Guard__Admins__RequireStrongFactor=true` and, if 48 hours isn't
  right, `Guard__Admins__GraceHours`.
- Code that makes `SecondFactors` or a `StepUpFilter` itself (a test double, say) follows the new constructors above.
- Not yet in the package: a step-up with a passkey on the token endpoint (the phone's), and signing in with a passkey
  alone.

## [0.6.0] - 2026-11-14

Accounts and groups in pages, as ABP's lists page. No new tables or columns; every other route is as it was.

### Added

- `GET api/guard/accounts/page` and `GET api/guard/groups/page`: ABP's `PagedAndSortedResultRequestDto` in
  (`SkipCount`, `MaxResultCount` 25 unless given and at most ABP's 1,000, `Sorting` as `field` or `field desc`,
  several by commas) and `PagedResultDto` out (`totalCount`, `items`). Accounts take the list's search as `Filter` and
  its `Status`, and sort by username, displayName, email, status, createdAt or lastLoginAt; groups take `Filter`,
  `DirectoryId` and `Kind`, and sort by name, kind or directory (its name). Ties go by id, so a page holds still while
  names change; a sort the list doesn't take is a 400 validation error. `AccountPageInput`, `GroupPageInput` and
  `GuardPaging` in AbpGuard.HttpApi.

### Changed

- `GET api/guard/accounts` and `GET api/guard/groups` are as they were (every match by name, at most 500): what
  pickers search.

## [0.5.0] - 2026-11-14

Guard's API is a package of its own, AbpGuard.HttpApi, as an ABP module's controllers are (`*.HttpApi`). No new tables or
columns, and the routes, shapes and behaviour are the same.

### Changed

- **The controllers moved to `AbpGuard.HttpApi`** (module `AbpGuardHttpApiModule`, which depends on `AbpGuardModule`):
  sign-in and sessions, OpenIddict's `/connect/*` handling, and everything under `api/guard/*`. Their types keep the
  namespace `AbpGuard.Controllers`, so code that names a DTO or a controller only needs the new package. `AbpGuard` alone
  is now the services, the tables and the seams, for a worker or a host that serves no API of Guard's.
- `GuardEvents` and `GuardOidc` stay in `AbpGuard` (same namespace), as its services use them; the security settings'
  loader is `GuardSecuritySettings.LoadAsync`, and `SecuritySettingsController.LoadAsync` still calls it.

### Upgrading

- Reference `AbpGuard.HttpApi` 0.5.0 (it brings `AbpGuard`), and put `typeof(AbpGuardHttpApiModule)` in your module's
  `[DependsOn]` in place of, or beside, `typeof(AbpGuardModule)`. Without it, the host has no sign-in, `/connect/*` or
  `api/guard/*` endpoints of Guard's.
- Remove `ConventionalControllers.Create(typeof(AbpGuardModule).Assembly)` if your module has it: that assembly
  holds no controllers now, and `AbpGuardHttpApiModule` adds its own to MVC.
- Keep every AbpGuard package at the same version (`AbpGuard`, `AbpGuard.Contracts`, `AbpGuard.Acting`,
  `AbpGuard.HttpApi`).

## [0.4.0] - 2026-11-14

The security log's feed can sign under a host's former header names too. No new tables or columns.

### Added

- **`GuardNames.FormerFeedSignatureHeaders`** (`Guard:Names:FormerFeedSignatureHeaders`, empty by default): each
  batch's signature goes under these headers as well as `FeedSignatureHeader`, with the same value, so a host can
  rename the header and a receiver set up under the old name keeps working while it moves. `SecurityFeed.Sign` takes
  them as `alsoUnder`; a name given twice, in any case, or empty is left out.

## [0.3.1] - 2026-11-13

Casl.Net 0.2.0 and its security fixes. No new tables or columns.

### Security

- **Casl.Net 0.2.0** (was 0.1.0): a null placeholder variable now fails an ability's build instead of matching every
  unassigned row, `ToMongoQuery` keeps deny-overrides, `PermittedFields` leaves out fields a deny pattern names, `$regex`
  decides the same in memory and on PostgreSQL, and a regex's time is bounded. `AbilityFactory` already builds each
  grant on its own: one whose rules no longer build is logged and left out, and one carrying a deny rule denies
  everything until it's fixed, so a broken grant can't widen access. A host that references Casl.Net itself should take
  0.2.0 too.

### Changed

- The README says the seeded admin signs in as `admin`, not with its email.

## [0.3.0] - 2026-11-11

What the host Guard came from built after 0.1.0, brought into the package: privacy (correction, erasure, retention,
the privacy notice and consent, breaches), names by language, renamed claims and plugins. Same tables in the `guard`
schema; eight new migrations, run at start as the others are.

### Added

- **Correction:** a person corrects their display name and chooses which confirmed address is their primary (the one
  before is told); admins do the same for internal accounts. `AccountChangedEto` carries the change.
- **Erasure:** a person asks to be erased, an admin erases an account or someone outside the site by an address, or
  declines; every module's and plugin's `IPersonalDataEraser` runs first, Guard's own last, and an erasure that meets a
  failing store waits to be resumed. Legal holds stop it. An erased account becomes "Former person {n}"
  (`AccountErasedEto`); those names are kept for erased accounts.
- **Retention:** stores declare rules (`IPersonalDataSweeper`), admins set and confirm their periods, and a daily sweep
  removes what's past them. A new site starts confirmed with the defaults; an upgraded one sweeps nothing until an admin
  confirms.
- **Privacy notice and consent:** versions in each language, accepted on sign-up, by people signed in and through a
  host's own forms (`IPrivacyNoticeAcceptance`); consent withdrawn where it's the legal basis.
- **Breaches:** alerts to site admins (`Guard:SecurityAlerts`), the security log as CSV, and a signed feed of it to a
  receiver outside the server's network.
- **Apps may register themselves** only once an admin allows it on a new site; an upgraded site keeps it on.
- **Names by language** for people, service accounts, directories (from a connector's settings), groups and roles;
  service accounts' pictures; directory connectors' warnings and settings checks.
- **Renamed claims and plugins:** `Guard:Names:Former` reads tokens made under a site's former claim and scope names;
  `PersonalDataKeys` moves what Guard keeps by a plugin's key when a host renames its plugins.
- Names a host may set: `Guard:Names:FeedSignatureHeader` (`X-Guard-Signature` by default) and
  `Guard:Pages:SecurityLog` (`/admin/security`).

### Changed

- Declining an erasure, adding a legal hold and marking a consent withdrawal handled ask for a step-up, as an admin's
  other changes do.
- `PersonalDataDeclaration.SchemaOf` names a plugin's schema from its app ID: `acme.notes` is `plg_acme__notes` ("."
  written "__", "-" written "_"). A one-word key from before app IDs keeps its old name. Code or tests that build
  `plg_{publisher}_{app}` themselves read no tables until they follow it.
- `IServiceAccounts` has `RenameAsync` and `SetPictureAsync`. A host's own implementation, or a test double, needs them
  before it builds.
- A new site refuses apps registering themselves until an admin allows it; an upgraded site keeps them allowed.

## [0.2.0] - 2026-11-10

Toda.Guard is now AbpGuard, a product of its own. Same code, tables and migrations, under new package ids and
namespaces, with neutral defaults for every name it writes. A host that ran Toda.Guard keeps its sessions, tokens and
protected data by setting the names it shipped with: see `docs/upgrading.md`.

The repository moved to [tekthar/abp-guard](https://github.com/tekthar/abp-guard), with its history.

### Changed

- **Packages and namespaces:** `Toda.Guard.Contracts`, `Toda.Guard.Acting` and `Toda.Guard` are `AbpGuard.Contracts`,
  `AbpGuard.Acting` and `AbpGuard`; namespaces follow. `TodaGuardModule` is `AbpGuardModule`, the admin policy is
  `GuardAdmin`, and the authentication schemes are `GuardBearer`, `GuardSession` and `GuardToken`.
- **Neutral defaults for the names Guard writes** (each still set by `Guard:Names`, `Guard:Cookies` and the rest):
  cookies `guard_session`, `guard_csrf`, `guard_embedded`; claims and app properties `guard_*`; the anti-forgery header
  `X-Guard-Csrf`; token prefixes `guard_pat_`, `guard_app_`, `guard_cs_`; scopes `api` and `api.read`; clients `web` and
  `mobile`; the second step's grant type `urn:abpguard:grant-type:second-factor`; the Data Protection purposes' prefix
  `AbpGuard`; groups `admins` and `users`. **Breaking** for a host that relied on the defaults: set the old names.
- **Error codes:** `Guard:Forbidden` and `Guard:TooManyRequests`. **Breaking** for clients that check the code.
- **Texts:** Guard's own texts mark the product's name, which comes from `Guard:Texts:ProductName`, else "AbpGuard".
  The seed's default names and the samples name no product.
- The personal-data declaration's JSON schema id is `urn:abpguard:personal-data@1`.
- Comments no longer cite design records by number.

### Added

- `scripts/check-names.sh`, run by CI on the sources and on the packages: the old product's name comes back nowhere.

## [0.1.0] - 2026-10-31

The fixes from a security review of 0.1.0-preview.1, which they all affect: update, and stop using the preview.

### Security

- Setting up an authenticator app with a sign-in ticket is refused when the ticket's second step is a code the site
  sends (email or a channel). Before, a password alone could put in an app of one's own there and pass the step without
  the code.
- A password reset ends what the old password signed in: browser sessions, the phone app's and scripts' sign-ins, and
  personal access tokens (apps a person allowed stay, as when they sign out everywhere). It is in the security log
  as `auth.password.reset`.
- A sign-up's confirmation link works only for the password that sign-up set: signing up again for the same address
  before confirming makes the links mailed before stop working.
- Sign-in, step-up and second-step limits take a try before the password or code is checked, and sending codes takes
  from its limits before a code is made, so requests sent at once can't go past a limit. A wrong password for a merged
  account counts toward the limit as any other.
- A security event keeps at most 256 characters of the username it was given.
- A recovery code, an emailed code, an authenticator's step and a sign-in ticket each pass once, however many requests
  use them together.
- The default messenger writes each header on one line: a name, address or subject with a line break no longer starts
  a header of its own.
- An access token is checked against its entry and its sign-in on every request: revoking it, revoking the app's
  permission, signing out everywhere, a lock or a merge stops it at once, not when its 15 minutes run out.
- With `Features:PersonalTokens` off, no personal access token signs in, those issued before included.
- A merge right short of an admin's lists, reads and resumes only the merges of accounts it may merge; resuming takes a
  step-up.
- CI pins each action by commit SHA, and Dependabot keeps the pins current.
- A sign-in refused before a password was checked (no such username, an account that can't sign in) takes as long as a
  wrong password, so its speed doesn't tell which usernames exist.
- Sign-in limits count a username's wrong passwords per IP address (5 in 15 minutes), with a cap of 50 from anywhere:
  guesses from elsewhere no longer lock a person out. A right step-up while the name is blocked answers
  `too_many_attempts` (429) and keeps the session; only the session's own wrong password at the limit ends it.
- Creating an account, a service account or a group, locking an account, removing an address and saving privacy
  settings ask for a step-up, as an admin's other changes do; a test keeps every new admin change to that.
- `Guard:Seed:AdminPassword` needs at least 10 characters when the admin is made. The sample host keeps its password in
  `appsettings.Development.json`, so a copy started in Production needs one of its own.
- Sign-in, handoff and consent redirects go through ASP.NET's `LocalRedirect` as well as Guard's own check: only a path
  of this site, whatever a request or a misconfigured `Pages:Consent` says.
- A data export is in the security log before its first byte goes out, and `privacy.export.ended` says after whether it
  finished (with what it held) or was cut off: a download stopped part way is logged too.
- An app is granted `offline_access`, and so a refresh token, only when it asked for it.
- With `Features:OAuthApps` off, the code flow and the authorization endpoint go too, discovery names neither them nor
  the registration endpoint, and apps' tokens issued before stop (their refresh is refused). With `ClientRegistration`
  off, discovery no longer names the registration endpoint.

### Changed

- A data export's own entry in the security log (`privacy.export.self`, `.account`, `.address`) now holds
  `{ state: "started", files }`; what it held is in the `privacy.export.ended` entry that follows it.
- One OpenIddict version for all its packages (7.7.1), and no explicit `Microsoft.Extensions.Identity.Core` (it comes
  with ASP.NET Core).

- Adding, removing or choosing an account's addresses (`POST /api/guard/accounts/{id}/emails`,
  `DELETE …/emails/{emailId}`, `PUT …/mail-to`) needs the Admin policy; an `update` right on accounts no longer
  reaches them. A person adds their own at `/api/guard/me/emails`, through a mailed link. **Breaking** for a host whose
  roles relied on `update`.
- Merging an account with a right short of an admin's is refused when the merger would be the survivor, or the account
  merged away holds grants or memberships added in Guard.
- Locking, unlocking or resetting the second factors of an account with an administrator's rights needs an
  administrator, whatever the actor's role says (the seeded Directory helpdesk's included).
- Allowing an app at `/connect/authorize` takes the browser's session: any bearer token is refused, the phone's and
  scripts' from the token endpoint too.
- Display names with a line break or another control character are refused at sign-up, and when an admin creates an
  account or a service account.

## [0.1.0-preview.1] - 2026-10-29

Extracted from Toda at 19563f7d, with its history for these paths. The first version as packages on nuget.org:
`Toda.Guard.Contracts`, `Toda.Guard.Acting` and `Toda.Guard`.

### Added

- Directories, accounts (people, service accounts and agents), groups, sign-in with web sessions and OpenIddict,
  OAuth apps, personal access tokens, step-up, two-factor sign-in, self-service sign-up and password reset,
  authorization with CASL .NET, and the security log.
- `GuardOptions` for everything a host sets: addresses and pages (with `{lang}`), cookies, clients, the API scope,
  features, the messenger's folder, the texts and product name, sign-up's default, the seeded names and two-factor.
- `GuardNames` (`Guard:Names`): the names Guard writes into tokens, headers, stored rows and protected data.
- `IServiceAccounts`: service accounts, and their tokens, made from a host's own code.
- Seams with defaults a host may replace: `IGuardMessenger`, `IGuardLocks`, `IGuardRateLimits`, `IGuardEventSink`,
  `IGuardBroadcast`, `IGuardSiteDefaults`, `ISignUpChallenges` and `ITokenRestrictions`.
- `AddGuardKeyRing`, with an optional certificate to encrypt the key ring at rest.
- `samples/Toda.Guard.SampleHost`, a host with the defaults only, and integration tests against PostgreSQL.
