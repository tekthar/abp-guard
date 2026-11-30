# A scope's members (AbpGuard 0.10.0): design for review

Status: **reviewed by both hosts (29 Nov: role names in the reader's language, one unit of work, anonymous without an
id, a change keeps its end date; the roles each caller may give, one refusal check and one applied call for every
write, the grant before and after a change, a repeat with details)** (29 Nov 2026). No code yet.

## Why

Hosts keep the people of a project, an org unit or a team as AbpGuard grants on a scope key (`project:{id}`,
`unit:{id}`): a role given to an account, a group or anonymous visitors, with the scope its rules read. Each host has
written its own members endpoints over `IRoleCatalog`, with the same checks and the same gaps (one has no change of
role, another no removal and no groups). AbpGuard.HttpApi serves them once, and the guard area's `ScopeMembersScreen`
draws them, so a host only says what its scope is, which roles it offers and who may change them.

## What it serves

`api/guard/scopes/{scopeKey}/members` (the key URL-encoded: `project%3A…`).

| | | |
|---|---|---|
| `GET` | the members and what may be done | `{ members, roles, canEdit }`; each role says whether the caller `mayGive` it |
| `POST` | gives a role to an account, a group or anonymous visitors | `{ roleKey, principalType, principalId?, validUntil?, details? }` → the member |
| `PUT {grantId}` | changes a member's role, its end, or their details | `{ roleKey, validUntil?, details? }` → the member |
| `DELETE {grantId}` | takes the role back | 204 |

- A member: `{ grantId, roleKey, roleName, principalType, principalId, principalName, validUntil, createdAt, details }`.
  One principal may hold several roles in a scope: each is a row.
- `roles`: the roles the scope offers, `{ key, name, description, subjects }`, where `subjects` says who may be given it
  (`Account`, `Group`, `Anonymous`). A role's name and description are the host's, in the reader's language, when it
  gives them (a role a feature adds, titled by the feature); otherwise the role's own. A member's `roleName` is the same.
- Anonymous visitors need no `principalId`: AbpGuard gives the role to `GuardConstants.AnonymousId` and ignores one sent.
- A `PUT` keeps the grant's `validUntil` unless one is given.
- `canEdit`: whether the caller may change the members; reading needs the scope's `Read` (below).
- The writes are a step-up of a new category, **`members`**, at the normal level (the password, or a passkey).
- A change of role is the old grant revoked and the new one given in one transaction, as anonymous roles' `ChangeAsync`
  is. Giving a role a principal already holds there answers the existing member (`IRoleCatalog.GrantAsync` is
  idempotent on role, principal and scope key).
- Anonymous visitors take the same checks as the Anonymous access page (`AnonymousGrants`): the place must be listed for
  `GrantPurposes.Anonymous`, and every allow rule limited to it. A host that offers no role to `Anonymous` never sees it.
- Answers: 404 for a scope the host doesn't know, 403 without `Read` (or `Edit` for a write, or for a role outside the
  caller's `Gives`), 400 for a role the scope doesn't offer to that kind of principal, 409 (`member_refused`, the host's
  reason as the message) when the host refuses the change, and the usual `principal_not_found`.
- In the security log as today (`grant.added`, `grant.removed`), with the scope key.

## What the host gives

One seam in AbpGuard.Contracts, required for the API to answer a scope:

```csharp
public interface IScopeMembership
{
    /// <summary>The scope by its key: null when this host doesn't keep it (the next implementation is asked; 404).</summary>
    Task<ScopeMembershipInfo?> FindAsync(string scopeKey, CancellationToken ct);

    /// <summary>What the person asking may do there: read the members, change them, and which roles they may give.</summary>
    Task<ScopeMemberAccess> AccessAsync(string scopeKey, CancellationToken ct);

    /// <summary>Before anything is written: a reason to refuse this change (409, shown as the message), or null.</summary>
    Task<string?> RefuseAsync(string scopeKey, ScopeMemberChange change, CancellationToken ct);

    /// <summary>
    /// Every write, inside its unit of work, after the grant is written and before it's committed: the host's own rows
    /// beside the grant (a contractor's company, a unit's manager). A throw undoes the grant.
    /// </summary>
    Task AppliedAsync(string scopeKey, ScopeMemberChange change, CancellationToken ct) => Task.CompletedTask;

    /// <summary>The host's details for each member's row, by grant id; none by default.</summary>
    Task<IReadOnlyDictionary<Guid, JsonObject>> DetailsAsync(string scopeKey, IReadOnlyList<GrantInfo> members, CancellationToken ct) =>
        Task.FromResult<IReadOnlyDictionary<Guid, JsonObject>>(new Dictionary<Guid, JsonObject>());
}

public sealed record ScopeMembershipInfo(JsonObject Scope, string Label, IReadOnlyList<ScopeRoleOption> Roles);

public sealed record ScopeRoleOption(string Key, IReadOnlySet<PrincipalType> Subjects)
{
    /// <summary>The role's name and description in the reader's language; the role's own when null.</summary>
    public string? Name { get; init; }
    public string? Description { get; init; }
}

/// <summary>Gives: the role keys this person may give, change to or from, and take back; null for every role offered.</summary>
public sealed record ScopeMemberAccess(bool Read, bool Edit, IReadOnlySet<string>? Gives = null);

public enum ScopeMemberChangeKind { Add, Change, Remove }

/// <summary>Who a change is about: an account (an agent's or a service account's, as AbpGuard knows it), a group, or anonymous visitors.</summary>
public sealed record ScopeMemberPrincipal(PrincipalType Type, Guid Id, string Name, bool IsAgent, bool IsService);

/// <summary>
/// One write. Before is the grant as it was (Change, Remove); After as it is (Add, Change), null in RefuseAsync, before
/// it's written. A change of role is a new grant, so Before and After have different ids.
/// </summary>
public sealed record ScopeMemberChange(
    ScopeMemberChangeKind Kind, ScopeMemberPrincipal Principal, string? OldRoleKey, string? NewRoleKey,
    GrantInfo? Before, GrantInfo? After, JsonObject? Details);
```

- `Scope` is what the grant carries for the role's `${grant.*}` placeholders (`{"projectId": …}`).
- Several `IScopeMembership` may be registered (projects, asset schemas): the first that knows the key answers.
- `AccessAsync` is the host's rule. One host lets those who may `manage` the project give every role; another lets a
  unit's manager give member, contractor and viewer, and an org admin every role. Site admins (`guard.site.admin`) may
  always read, edit and give every role offered. AbpGuard enforces `Gives` on every write: the role added, the roles
  changed from and to, the role taken back. So a manager can't touch another manager's grant or an org admin's. `GET`'s
  `roles` says which ones the caller may give (`mayGive`), so the screen offers only those.
- `RefuseAsync` is asked before every write, with the details sent: the rules a role's subjects and `Gives` can't say
  (no admin role, or nothing beyond viewer and member, for an agent's account). A refusal is a clean 409 with nothing
  written.
- `AppliedAsync` is called for every write, with or without details: the host keeps its rows in step with the grants.
  AbpGuard never reads the details; the host validates them, and throws a `UserFriendlyException` to refuse.
- **One unit of work.** A write opens one transactional ABP unit of work (`requiresNew`): the grant (`IRoleCatalog`,
  through `GuardDb.RunAsync`, which joins it), then `AppliedAsync`, then the commit. When `AppliedAsync` throws, the
  unit of work isn't completed and neither is saved. The host's rows must be written through ABP (a repository, or a
  DbContext from ABP's provider) to join it. When the host's context and Guard's share a connection string they commit
  as one transaction; on two databases ABP commits each as the unit of work completes, so only a failure during that
  commit itself could keep one without the other.
- **A repeat.** A `POST` of a role the principal already holds there answers the existing member. With `details`, it's
  a change of details: `RefuseAsync` and `AppliedAsync` see Kind `Change`, the same role, and `Before` and `After` the
  same grant. Without details, nothing is written and the host isn't called. A `PUT` with the same role and end changes
  only the details, on the same grant; a new end, like a new role, is a new grant in the same step.

## In the guard area (@abpjs/ui, after this)

`ScopeMembersScreen({ scopeKey })` lists the members (a person, a group, anonymous visitors), picks people and groups
from AbpGuard's own lists, offers only the roles the caller may give, changes a role inline and removes one, with the step-up as usual. Two slots take the host's
details: `guard.members.add.fields` (in the add dialog, `{ scopeKey, register }`) and `guard.members.row.panel` (under a
row, `{ scopeKey, member, reload }`).

## Questions for review

Both hosts agreed to each; their notes are after it.

1. **Roles as members.** The project-settings proposal says "a person, group, role or anonymous". Grants have no role
   principal (`PrincipalType` is Account, Group, Anonymous), so a role can't be a member. Proposed: leave it out; a
   group does the same job. *Both: agreed.*
2. **Paging.** `GET` answers every member at once. A unit of thousands of people would want pages. Proposed: no paging
   now (a scope's grants, not its people through groups), and `?search=` later if a host needs it. *Both: agreed;
   their largest scopes hold hundreds of grants, or tens.*
3. **Who reads.** Should reading need `Read` from the host, or is anyone who may read the scope allowed to see its
   members? Proposed: the host's `Read`, so a host can keep members to its admins. *Both: agreed.*
4. **Details at add time.** A contractor's company comes with the add. Is one `details` object on `POST`/`PUT`
   enough, or does a host need to refuse before the grant is made (then `RefuseAsync` gets the details too)? *Both: one object is enough, since `AppliedAsync` runs in the grant's unit of work and can refuse there; the
   details also go to `RefuseAsync`, so a refusal comes before anything is written.*

## Not in this release

Paging and searching the members list; a member's history; members through groups ("everyone who can see this"), which is Guard's
"Effective access", not this list.

## People to add (0.11.0)

The guard area's add dialog picks people and groups. AbpGuard's own lists (`/accounts`, `/groups`) need the caller to
read accounts, and site admin for groups, so a project's admin who isn't a site admin couldn't search them. A scope's
editors get their own search, as narrow as adding someone needs.

`GET api/guard/scopes/{scopeKey}/members/candidates?search=&type=` → `{ accounts: [{ id, username, displayName,
isAgent }], groups: [{ id, name }] }`

- **Who may.** Whoever may change the scope's members: the host's `AccessAsync` with `Edit`, or a site admin. Anyone
  else is 403, and a scope no host keeps is 404, as for the members. A personal token limited to some scopes is limited
  here by the same `AccessAsync`.
- **Which kinds.** `type` is `Account` or `Group`; absent, both. A kind is searched only when the caller may give some
  role the scope offers to it (no groups for a manager who gives only person roles).
- **What it finds.** At least two characters, counted as a person counts them (Unicode text elements, so two Arabic
  letters are enough); fewer answers nothing. Accounts by username, display name and the names in other languages,
  anywhere in them, and by an email address only when it's the whole address (any case), so the search can't list a
  site's addresses by their start. Groups by name.
- **Who it leaves out.** Accounts that aren't active (deactivated, or locked by an admin; a sign-in lockout after wrong
  passwords hides no one), merged into another, or erased; service
  accounts, except agents (flagged `isAgent`, since they may hold roles below admin; the host's `RefuseAsync` still
  applies when one is added); and anonymous visitors, who have no search.
- **What it says.** An account's id, username and display name, and whether it's an agent: no address, status or
  directory. A group's id and name.
- **How many.** 20 of each kind, exact username or name matches first, then by display name or name.
- **The host's say.** `IScopeMembership.FilterCandidatesAsync(scopeKey, found)` narrows what was found (a unit's
  manager sees only the company's people); it returns all of them by default.
- **How often.** 60 searches a minute for each caller (`IGuardRateLimits`, so several servers count together); past
  it, 429 with `Guard:TooManyRequests`. A search too short to look is answered without counting.
- Nothing is written, so there's no step-up and no security log line.

In the guard area, `ScopeMembersScreen`'s pickers search here by default, and fall back to `/accounts` and `/groups`
when the server has no such route (a 0.10.0 server answers 405, a proxy may answer 404; a 403 or 429 is shown, not
fallen back from); a host's `searchAccounts` and `searchGroups` still win.
