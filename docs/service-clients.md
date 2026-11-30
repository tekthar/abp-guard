# Service clients (AbpGuard 0.11.0): design for review

Status: **draft, reviewed twice (22 Nov: the secret check moved to the application manager; audit, token rows, rate limit, merges, app lists; then the limit claims in the form ActingContext reads, client tokens with apps off, atomic counters, the rate limit counted from token rows, the amr note)** (22 Nov 2026). Built on main after 0.10.0: step 1 (the table, the secrets and
`IServiceClients`) and step 2 (the grant and the handlers) done 30 Nov 2026. What step 2 found is under "As built".

**In 0.11.0:** steps 1 and 2, off by default (`Guard:Features:ServiceClients`). A host makes and manages clients through
`IServiceClients`. **Step 3** (the admin endpoints, the hold, and an unlock that also clears address locks) is done on
main for the next release, after review of the plan (30 Nov); see "In Guard's administration". Steps 4 and 5
(the panel in @abpjs/ui, the full upgrading notes) follow.

## Why

A host sometimes has to let another server act as one of its service accounts for as long as the link lasts. A plugin
marketplace is the first: each site that connects downloads plugins as its company's site account, long after the
admin who connected it has left. Personal tokens don't fit. They are long-lived bearer secrets with an expiry the
holder can't renew, and they go out in every request. What fits is OAuth's client credentials:
- a client ID and a secret, kept by the server that holds them and sent only to the token endpoint;
- short access tokens, made again as needed;
- a secret replaced without stopping the servers that use it.

## What a service client is

- A **confidential client bound to one service account**. A service account may have several clients, each with a name
  ("acme site HQ", "acme site DR"), so one is deleted without the others. An agent's account has none, as it holds no
  tokens.
- It carries the same **limits a personal token does**, checked the same way by the host:
  - its access, read or write;
  - the resources it's limited to (none for all);
  - its tools (none for all).

  A client is never wider than its account's rights.
- **Its client ID** is `svc_` and 20 random base32 characters. The ID isn't a secret: it shows in lists and logs.
- **Its secret** is `gss_` and 43 base64url characters, 256 random bits. It's shown once, when made or replaced. Guard
  keeps only its SHA-256, as it does for personal tokens: a secret that random needs no slow hash.
  - The first 8 characters are kept to show in lists, with the prefix.
  - Secret checks compare in fixed time.

## The grant

`POST /connect/token` with `grant_type=client_credentials`, `client_id` and `client_secret`, in HTTP Basic or the form
body, both as OAuth allows. `scope` is optional. The only scope given is the API's (`GuardOptions.ApiScope`):
- there's never `offline_access` or a refresh token;
- an id token is never given.

**The token:**
- The subject (`sub`) is the service account, so the host's rights apply as for any of its tokens.
- It also carries `name`, `display_name` and the client's ID (`client_id`, its own claim).
- **The client's access and limits go under the claims `ActingContext` already reads, in the form it reads them**
  (review, 22 Nov). `ActingContext` applies a token's limits only when `GuardNames.TokenClaim` parses as a Guid. Any
  other value there would let a read-only client write, with no resource or tool limits. So:
  - `TokenClaim` is the client row's `Id`, a Guid, never `svc_…`;
  - `TokenAccessClaim` is `read` or `write`;
  - each resource is one `TokenProjectClaim`, and each tool one `TokenToolClaim`, as personal tokens' are.

  There's no new claim for limits. A test proves it: a read-only client limited to one resource is refused a write,
  and refused another resource.
- Its `amr` is `["client"]`. It has no `auth_time` and no strong-time claim, so **a service client never passes a
  step-up**. A host that wants a client to do something sensitive builds that on purpose, through
  `IServiceClients` below.
- It lasts **10 minutes** by default (`Guard:ServiceClients:TokenMinutes`, 5 to 60).

**What the endpoint checks, in order. Any failure answers `invalid_client`, with no detail that tells an unknown ID from
a wrong secret:**
1. The feature is on: `Guard:Features:ServiceClients`, off by default. The discovery document lists
   `client_credentials` only while it's on.
2. The client exists, isn't deleted and isn't locked out.
3. The secret matches the current hash, or the previous one while its overlap lasts.
4. The account is active, a service account, not an agent's, and not merged.
5. The client's rate limit isn't spent: 60 tokens an hour by default (`Guard:ServiceClients:TokensPerHour`).
   - A server should keep its token until shortly before it expires and only then ask again. That's about 6 an hour per
     server, so a client shared by up to about ten replicas fits.
   - Past the limit the answer is `invalid_client`, like any other refusal, and the first refusal in an hour is
     audited.
   - **What it counts:** the client's application's `oidc_tokens` rows made in the last hour. That's exact across
     servers and survives restarts, where an in-memory counter would allow 60 per replica. It needs an index on
     `oidc_tokens (application_id, creation_date)`. That table is OpenIddict's context's, so the index comes with the
     rate limit in step 2, as a migration of that context.

**What goes in the security log, and what doesn't** (review, 22 Nov: one row per token would be 144 a day per client):
- **Audited:**
  - every admin or host change (made, new secret, previous secret ended, unlocked, deleted);
  - the first token after a new secret;
  - any token taken with the previous secret, so a host can see who hasn't switched before the overlap ends;
  - the first token from an address the client hasn't used before (the last 5 addresses are kept on the row);
  - lockouts, and the first rate-limit refusal in an hour.
- **On the client's row instead:** routine tokens only update `last_used_at` and `last_used_from`, at most once a
  minute.

**How it fits OpenIddict (7.7):**
- Each client also has an OpenIddict application row (confidential, permitted the token endpoint, the
  `client_credentials` grant and the API scope). OpenIddict then records each token's entry against that application,
  and the entry checks Guard already runs (`EnableTokenEntryValidation`) cover these tokens.
  - The application row is marked as a service client's (its type, `service-client`, in its properties). Guard's
    lists of apps and OAuth grants, Your account's apps, dynamic registration and the consent page all skip it. The
    application row is only ever made or changed through `IServiceClients`.
- Guard keeps the secrets in its own table, not in OpenIddict's single `ClientSecret`. The secret check is the
  **application manager's**. Guard replaces `OpenIddictApplicationManager<T>` (`ReplaceApplicationManager`) and
  overrides `ValidateClientSecretAsync`. A handler ordered before OpenIddict's `ValidateClientSecret` wouldn't work:
  7.x runs that check whatever another handler decided, and removing it would remove it for every confidential app.
  - **For a service client's application**, the override:
    - checks Guard's table: the current hash, then the previous one within its overlap, comparing in fixed time;
    - refuses a locked client before comparing anything;
    - counts a wrong secret toward the lockout, and clears the count on success.
  - **For every other application** it defers to the base check, so the web client and confidential apps are
    unchanged.

  The PBKDF2 `ClientSecret` OpenIddict wants on a confidential application is a random value nobody has, and it's
  never checked.
- The grant is enabled (`client_credentials` in the server's grant types) only while the feature is on, as the code flow
  already is for apps. That's read when the site starts, so **a site that turns service clients on restarts** before
  the token endpoint and the discovery document take the grant. The token endpoint and the token check also read the
  switch on each request, so turning it off stops clients at once, restart or not. While the grant isn't listed, the
  discovery document (`/.well-known/openid-configuration`) doesn't name `client_credentials`, so a client that reads
  it doesn't try.
- **Apps switched off don't stop service clients.** The validation handler that refuses tokens carrying `TokenClaim`
  while `Features.OAuthApps` is off would otherwise refuse every client token too. It skips tokens whose `amr` is
  `client`, and the service-client check below stops those instead. A test runs with apps off and clients on.
- **Their own validation check.** A client token is refused when the feature is off, its client is deleted or locked,
  or its account isn't active.
- **Token rows.** Each token is an `oidc_tokens` row. Guard's retention prunes client-credentials tokens a day after
  they expire (`Guard:ServiceClients:TokenRetention`), not the month it keeps people's. Otherwise each client would
  leave about 4,300 rows behind.

## Secrets: replacing one without stopping the servers

- **New secret** makes a new one and shows it once. The previous hash stays valid until the overlap runs out, a day by
  default (`Guard:ServiceClients:Overlap`, from zero to 7 days).
  - A second replacement within the overlap ends the first previous secret at once. There are never more than two
    valid secrets.
  - An overlap of zero ends the old secret at once: that's the choice when a secret leaks.
- **End the previous secret now** is a separate action, for a holder that has switched over early.
- Tokens already issued live out their 10 minutes. Replacing a secret is routine, not a revocation.

## Ending it

- **Deleting a client:**
  - revokes its tokens at once (by its application, through OpenIddict's token entries);
  - deletes its hashes and its application row.

  The audit log keeps its history. A deleted client's ID is never given out again.
- **An account that stops being active** (deactivated, locked or merged) gets no new token. Its clients' live tokens are
  revoked with its other sign-ins:
  - `AccountSessions.EndEverywhereAsync` also revokes the subject's client tokens;
  - a validation handler refuses a client token whose account isn't active, as a backstop if a revocation is missed.

  The clients themselves stay, so reactivating the account brings them back.
- **Merging accounts.** A merged account never comes back, so a merge deletes the merged account's clients. Their tokens
  are revoked and each deletion is audited, so the survivor never quietly inherits another account's credentials. A
  host that wants the survivor to have a client makes a new one. In Guard's own merge, `created_by` moves to the
  survivor, as the other `*By` columns do (so hosts' account-column tests stay green).
- **Deleting an account.** 0.9.0's delete already refuses service accounts. `created_by` follows the account-deletion
  order with the other admin-made records.
- **Lockout is per client and address, never per client alone** (review, 30 Nov). A client ID isn't secret, so a
  client-wide lock would let anyone keep the real server out by sending wrong secrets.
  - 10 wrong secrets in 15 minutes from one address lock that address out of the client for 15 minutes
    (`Guard:ServiceClients:Lockout`). Other addresses, the real server's among them, go on getting tokens. The lock is
    audited with the address.
  - Every wrong secret also counts against the address in the sign-in limits, as a wrong password does. An address
    over that limit is refused before any lookup, so a guesser is stopped whichever client it tries. An unknown client
    ID counts the same way.
  - With 256-bit secrets, neither limit is what protects the secret; they keep a guesser's traffic down.
  - The address is the request's `RemoteIpAddress`. Behind a proxy, the host must set up forwarded headers, as sign-in's
    rate limit already needs. Otherwise every server looks like the proxy, and one guesser locks them all out.
  - The counters are the site's rate limits (`IGuardRateLimits`), shared by every server. An address lock ends on its
    own, or an admin's unlock clears it with any hold (step 3).
  - `locked_until` on the row is a deliberate lock, the hold, an admin's or the host's, that keeps every address out
    (`LockAsync`, `POST …/lock`).
  - `last_used_*` changes in one conditional update (`ExecuteUpdate`), written only when over a minute old, never
    read-modify-write.

## For the host: `IServiceClients` (AbpGuard.Contracts)

Like `IServiceAccounts`: each call is audited as whoever the host acts for. The host decides who may ask and which
step-up it takes (the marketplace's `sites`).

```csharp
public sealed record ServiceClientInput(Guid AccountId, string Name)
{
    public string Access { get; init; } = "read";          // read or write
    public IReadOnlyList<Guid>? ResourceIds { get; init; }  // none for all
    public IReadOnlyList<string>? Tools { get; init; }      // none for all
}

public sealed record ServiceClientInfo(
    Guid Id, Guid AccountId, string Name, string ClientId, string SecretPrefix, string Access,
    IReadOnlyList<Guid>? ResourceIds, IReadOnlyList<string>? Tools,
    DateTime CreatedAt, DateTime SecretMadeAt, DateTime? PreviousSecretEndsAt,
    DateTime? LastUsedAt, string? LastUsedFrom, DateTime? LockedUntil);

public sealed record NewServiceClientSecret(ServiceClientInfo Client, string Secret);

public sealed record CheckedServiceClient(ServiceClientInfo Client, bool PreviousSecret);

public interface IServiceClients
{
    Task<NewServiceClientSecret> CreateAsync(ServiceClientInput input, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ServiceClientInfo>> ListAsync(Guid accountId, CancellationToken cancellationToken = default);
    Task<ServiceClientInfo?> FindAsync(string clientId, CancellationToken cancellationToken = default);
    Task<CheckedServiceClient?> CheckSecretAsync(string clientId, string secret, CancellationToken cancellationToken = default);
    Task<NewServiceClientSecret> NewSecretAsync(Guid clientId, TimeSpan? overlap = null, CancellationToken cancellationToken = default);
    Task EndPreviousSecretAsync(Guid clientId, CancellationToken cancellationToken = default);
    Task LockAsync(Guid clientId, DateTime until, CancellationToken cancellationToken = default);  // step 3: a hold
    Task UnlockAsync(Guid clientId, CancellationToken cancellationToken = default);  // ends a hold, clears address locks
    Task DeleteAsync(Guid clientId, CancellationToken cancellationToken = default);
}
```

- A name is unique within its account, compared ignoring case, at most 100 characters.
- An account has at most 50 clients (`Guard:ServiceClients:PerAccount`).

### A server acting on its own credentials

Some of a host's endpoints let the server holding a client act on that client: the marketplace lets a linked site take
a new secret, or end its own link. These check the secret itself, never a token. Otherwise a token that leaked for its
ten minutes could mint a secret that outlives it by years, or cut the real server off.

- **What the endpoint takes:** HTTP Basic with the `svc_` ID and the current `gss_` secret, and no bearer token.
- **What it calls:** `IServiceClients.CheckSecretAsync`. This checks the secret as the token endpoint does: the switch
  on; the address not blocked for failures nor locked out of the client; the client not held; its account active; the
  current secret, or the previous one within its overlap.
  - A wrong secret, or an ID that is no client's, counts against the address.
  - The answer is the client, or null with nothing saying why. Answer null as the token endpoint answers: 401,
    `invalid_client`.
- **`PreviousSecret`** says the previous secret matched. A host may refuse that one for a new secret, so only the
  holder of the current secret replaces it.

`ServiceClientChangedEto` (made, new secret, deleted) lets a host keep its own records in step. For example, the
marketplace's `LinkedSite` follows its client's deletion.

## In Guard's administration

**Endpoints**, next to the service account's tokens (`api/guard/service-accounts/{id}/clients`), for site admins.
`{clientId}` is Guard's id for the client (`ServiceClientInfo.Id`), never its `svc_` client ID; one that isn't the
account's answers 404, as one that doesn't exist does.

| | Step-up | Needs the switch |
|---|---|---|
| `GET` | | |
| `POST` a new client, with its secret once | `service-accounts` | yes |
| `POST {clientId}/secret` a new secret, with `overlapHours` (0 to 168, optional) | `service-accounts` | yes |
| `DELETE {clientId}/previous-secret` end the previous secret now | | |
| `POST {clientId}/lock` hold it `until` a time (future, within a year) | | |
| `POST {clientId}/unlock` end a hold, and let locked-out addresses back in | `service-accounts` | |
| `DELETE {clientId}` delete it | | |

- **Only what gives access takes the step-up** (review, 30 Nov): making a client, a new secret, unlocking. Holding,
  ending a previous secret and deleting are the safe direction; stopping a leak never waits on a step-up, as revoking
  a service account's token never has.
- **Only what gives access needs the switch.** A site that turns service clients off after using them can still list,
  hold, unlock and delete what it made (`IServiceClients` promises the same).
- **The hold** (`IServiceClients.LockAsync`, `locked_until`) is the one reversible pause: no address gets a token and
  live tokens stop at once (the validation handler reads it), while someone looks into a runaway or suspect
  integration. Deleting can't be undone, and a new secret needs the other side to change. Holding again replaces the
  time. It's audited as `service-client.held`, apart from `service-client.locked` (wrong secrets locking an address),
  which is an attack signal a rule may watch.
- **Unlock** ends a hold and also lets back in each address wrong secrets locked out, as when the real server tried a
  secret replaced with no overlap before it had the new one. The rate-limit keys are kept hashed, so the addresses come
  from this client's `service-client.locked` entries of the last `Lockout.Minutes`; each still locked has its lock and
  failure count reset. The audit names them. With nothing locked, nothing happens and nothing is audited.
- The OpenAPI document (`docs/openapi/abpguard.json`) gets them, and the token endpoint's new grant is noted in
  `docs/upgrading.md`.
  - The notes also give the new `amr` value `client`, for hosts with their own `amr` checks. A client token carries
    neither `pwd` nor `mfa`, which is intended, but a host should know.

**@abpjs/ui (guard area): a `ServiceClientsPanel`** for a service account's page, beside its tokens:
- **The list:** each client's name, client ID, access and limits, when made, when last used and from where, the secret's
  prefix, and "the previous secret works until …" or "locked until …".
- **New client** and **New secret** show the secret once, with a copy button. The ID and the token address are given
  with it, so the person on the other end has everything in one place.
- **End previous secret**, **Unlock** and **Delete**, each confirmed. Delete says the servers using it stop within a few
  seconds.

@abpjs/ui has no service-accounts screen yet. Hosts put the panel on their own page until one moves there; that move is
separate work. The texts go into all of the area's languages in the same change.

## Data

One table, `guard.service_clients`, in Guard's own context (migration `ServiceClients`):
- `id`, `account_id`, `name`, `client_id` (unique), `application_id` (OpenIddict's, unique);
- `secret_hash` and `secret_prefix`, `secret_made_at`;
- `previous_secret_hash` and `previous_secret_ends_at`;
- `access`, `resource_ids` (uuid[]) and `tools` (text[]), as personal tokens keep them;
- `created_at`, `created_by`;
- `last_used_at`, `last_used_from` and `recent_addresses` (text[], the last 5);
- `locked_until`, a deliberate lock. Wrong secrets are counted in the site's rate limits, per address, not on the row
  (step 2's review dropped `failed_count` and `failed_since` in the migration `ServiceClientAddressLocks`).

Columns are named as Guard's other tables' are (`AccountId`, `SecretHash`, …). A unique index on `("AccountId",
lower("Name"))` holds a name unique within its account when two servers make one at once.

**Personal data.** `created_by` is a person, so the privacy map lists it with the other admin-made records. The last
address used is the client server's, not a person's.

## As built (step 2, 30 Nov)

- **The secret check** is `ServiceClientApplicationManager` (OpenIddict's application manager, replaced). For an
  application marked `service-client` it asks `ServiceClientGrant`. It refuses an application with no row, a
  deliberately locked client, an address locked out of the client, and the switch off. A wrong secret counts against
  its address: in the sign-in limits, and toward that address's lock on the client. Only the server that takes the
  lock audits it.
- **An unknown client ID** is refused by a handler before OpenIddict's `ValidateClientId`, with the same error and
  description as a wrong secret (OpenIddict words the two differently). It counts against the caller's address in the
  sign-in limiter, and an address over that limit is refused before any lookup.
- **The token** comes from the token endpoint's `client_credentials` branch (`TokenController`). Once the client is
  authenticated, an inactive account and a spent rate limit answer `invalid_client` and say which, since the secret is
  proven by then.
- **The audit** has five new types: `service-client.first-token`, `.previous-secret-used`, `.new-address`, `.locked`,
  `.rate-limited`.
  - The first token after a new secret is caught by its own update, `LastUsedAt` before `SecretMadeAt`.
    Its detail says which secret took it (`"secret": "previous"` or `"current"`): during an overlap that's often still
    the old one, which then also logs `previous-secret-used`.
  - A first token doesn't also log a new address.
- **The token check** shares the apps-off handler (`ValidateAccessToken + 1_000`): one handler, so no client token
  falls between them. It refuses a client token when the switch is off, its row is gone or locked, its account isn't
  active, or the subject isn't the client's account.
- **Ending it:**
  - `AccountSessions.EndEverywhereAsync` revokes the account's clients' tokens by application. Deactivating a service
    account goes through it, so a live token stops at the next request, and activating the account brings its clients
    back.
  - A merge deletes the merged account's rows, applications and tokens in its own transaction, audits each, and
    publishes `ServiceClientChangedEto` `deleted`. Its step counts them as `clients`.
- **Deleting a client's application:**
  - Its tokens and permissions are deleted directly first, and what the request's context had read of them is
    forgotten.
  - Then OpenIddict deletes the application, which also clears its cache.
  - Why: a request that read the account's tokens and then revoked them in bulk holds stale copies, and OpenIddict's
    own delete failed its concurrency check on them.
- **Retention**, under the app sign-ins rule:
  - client tokens go a day after they expire (`TokenRetention`);
  - an application marked `service-client` with no row goes once its `made_at` property is an hour old, or at once if
    it has none.
- **The settings** are checked at start: `TokenMinutes` 5 to 60, `TokensPerHour` at least 1, `Overlap` zero to 7
  days. Outside those, the site doesn't start.
- **The index** on `oidc_tokens ("ApplicationId", "CreationDate")` comes from OpenIddict's context's migration
  `ServiceClientTokens`.

## Not in this release

- **Private-key JWT client authentication** (RFC 7523), a client proving itself with a key instead of a secret. The
  table leaves room for a key, but a secret in the holder's own kept secrets is enough for the marketplace now.
- **Clients registering themselves** (dynamic registration stays for public apps only).
- **Self-rotation by the client** (RFC 7592). A host that wants a holder to replace its own secret builds it on
  `IServiceClients`. Guard doesn't give a stolen secret the means to lock out the real holder.
- **A secret-scanning pattern** for `gss_` secrets (GitHub custom patterns): the prefixes are chosen for it, and the pattern comes after the release.

## Packages and order

- No new package ID: it all lives in AbpGuard, AbpGuard.Contracts and AbpGuard.HttpApi, so the nuget.org glob is
  unchanged.
- **Files it touches that 0.10.0 may also touch:**
  - the Guard context and its model snapshot;
  - `AbpGuardModule.cs` (the grant and handlers);
  - `AccountSessions.cs`;
  - `TokensController.cs`;
  - the OpenAPI document;
  - `CHANGELOG.md`.

  So it waits for 0.10.0 on main.
- Built in this order:
  1. the table, the secrets and `IServiceClients`, with tests;
  2. the grant and the handlers, with tests on Postgres through the real token endpoint;
  3. the admin endpoints and OpenAPI;
  4. the panel in @abpjs/ui;
  5. the changelog and upgrading notes.

  The release follows the user's go.
