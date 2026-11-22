# For ABP developers: where ABP's layers are

AbpGuard is an ABP module that does what ABP's Identity, Account, PermissionManagement and OpenIddict modules do
together, but it isn't split into ABP's standard module layers. This page maps one onto the other.

| ABP's layer (`abp new -t module`) | In AbpGuard |
|---|---|
| `*.Domain.Shared` (constants, error codes) | `AbpGuard.Acting`: `GuardErrorCodes`, `GuardStatusCodes`, `GuardNames`, `GuardPolicies`; `AbpGuard.Contracts` for the rest |
| `*.Domain` (entities, domain services) | `AbpGuard`: `Domain/` (accounts, groups, directories, roles and grants, sessions, tokens, the security log), `Services/` |
| `*.Application.Contracts` (DTOs, interfaces) | `AbpGuard.Contracts`: lookups other modules use (`IAccountLookup`, `IGroupLookup`…), events (`*Eto`), personal data, merges, directories |
| `*.Application` (application services) | `AbpGuard`: `Services/` (account, group, directory, privacy and security services) |
| `*.EntityFrameworkCore` | `AbpGuard`: `Data/GuardDbContext` with its own migrations in the package, schema `guard`, run at start by `GuardDatabase.MigrateAsync` |
| `*.HttpApi` | `AbpGuard.HttpApi` (since 0.5.0): `Controllers/`, under `api/guard/*`, plus OpenIddict's endpoints (`/connect/*`) |
| `*.HttpApi.Client` | Not yet |
| `*.Web` / `*.Blazor` | `@abpjs/guard` (planned), released with the packages |
| Request-time helpers | `AbpGuard.Acting`: `ActingContext` (who is acting, and as what), `[StepUp("category")]` (the password again, or a passkey or the app for a strong category), read-only requests |

Connections (`AbpConnections`, since 0.8.0) are a module whose tables live in the host's own context:

| ABP's layer | In AbpConnections |
|---|---|
| `*.Domain.Shared` | `AbpConnections`: `ConnectionStatus`, `ConnectionAuditTypes`, `ConnectionsOptions` |
| `*.Domain` | `AbpConnections`: `Connection`, `ConnectionAccount`, and `ConnectionManager` (its domain service) |
| `*.Application.Contracts` | `AbpConnections`: the views (`ConnectionView`, `ConnectionChange`…) and the seams (`IConnectionKind`, `IConnectionKinds`, `IConnectionUses`, `IConnectionLocks`) |
| `*.EntityFrameworkCore` | `AbpConnections`: `IConnectionsDbContext` and `ConfigureConnections`, for the host's context (`ReplaceDbContext`) and its migrations |
| `*.HttpApi` | `AbpConnections.HttpApi`: `ConnectionsController` under `api/connections`, and `IConnectionRights` |

Notices (`AbpNotify`, since 0.10.0) are a module whose tables live in the host's own context too, on AbpConnections:

| ABP's layer | In AbpNotify |
|---|---|
| `*.Domain.Shared` | `AbpNotify`: `NoticeChoices`, `DigestFrequencies`, `DevicePlatforms`, `NotifyOptions`, `NoticeOptions`, `NoticeEventOptions`; `AbpNotify.Contracts`: `NotifyTemplateKinds` |
| `*.Domain` | `AbpNotify`: the entities (`Notice`, `NotificationSettings`, `ChannelAddress`, `ChannelTarget`, `PersonDevice`…), `NoticeStore`, `NoticeSender`, `ChannelAddressBook`, `DeviceBook`, `ChannelTargetStore`, and the Slack, Teams and push channels |
| `*.Application.Contracts` | `AbpNotify.Contracts`: the channel contract (`INotifyChannel`, `IPersonalNotifyChannel`, `NotifyDelivery`, `INotifyAddresses`, `INotifyChannels`) and the messenger (`INotifyMessenger`, `NotifyMessage`); `AbpNotify`: the views and the other seams (`INotifyPeople`, `INoticeDigests`, `INoticeBroadcast`, `IPushMessages`) |
| `*.EntityFrameworkCore` | `AbpNotify`: `INotifyDbContext` and `ConfigureNotify`, for the host's context (`ReplaceDbContext`) and its migrations |
| `*.HttpApi` | `AbpNotify.HttpApi`: the controllers under `api/notify`, and `INotifyRights` |

## What works the ABP way

- **Modules:** `AbpGuardModule`, `AbpGuardHttpApiModule` and `AbpGuardActingModule`, with `[DependsOn]` on ABP's own
  modules and OpenIddict.
- **The database:** a context of its own (`GuardDbContext`, an `AbpDbContext`) with migrations shipped in the package,
  like a module whose tables live apart from the host's; it uses ABP's event outbox (`IHasEventOutbox`).
- **Events:** distributed events with `*Eto` records (`AccountCreatedEto`, `AccountErasedEto`…) through ABP's event bus.
- **Options:** `GuardOptions` and its parts, from the `Guard` section of configuration.
- **Replacing a part:** the seams in `Seams/` (messenger, message templates, rate limits, locks, event sink, the
  security feed, site defaults) are services you replace in `ConfigureServices`.
- **Errors:** `GuardErrorCodes`, mapped to HTTP statuses for the API.

## Where it differs, and why

- **Authorization is CASL, not ABP's permission definitions:** roles hold rules in CASL's format (`manage` on
  `Record` where the project is the grant's), so a grant can be scoped to a project, a directory or a schema, which
  ABP's permissions (per user or role, site-wide) can't say. `GuardPolicies` gives ASP.NET Core policies over them.
- **Services, not application services:** plain services with no `I*AppService` interfaces and no auto API controllers.
- **Texts:** messages and mail texts are English by default and set per site through `GuardTextOptions` and the
  message templates seam, not through ABP's localization resources.
- **One main package:** domain, services and EF Core are in `AbpGuard`. A split into ABP's layers is a decision for
  before 1.0.
