# A scope's members (AbpGuard 0.10.0): design for review

Status: **draft for review** (29 Nov 2026). No code yet.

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
| `GET` | the members and what may be done | `{ members, roles, canEdit }` |
| `POST` | gives a role to an account, a group or anonymous visitors | `{ roleKey, principalType, principalId, validUntil?, details? }` → the member |
| `PUT {grantId}` | changes a member's role, or their details | `{ roleKey, details? }` → the member |
| `DELETE {grantId}` | takes the role back | 204 |

- A member: `{ grantId, roleKey, roleName, principalType, principalId, principalName, validUntil, createdAt, details }`.
  One principal may hold several roles in a scope: each is a row.
- `roles`: the roles the scope offers, `{ key, name, description, subjects }`, where `subjects` says who may be given it
  (`Account`, `Group`, `Anonymous`).
- `canEdit`: whether the caller may change the members; reading needs the scope's `Read` (below).
- The writes are a step-up of a new category, **`members`**, at the normal level (the password, or a passkey).
- A change of role is the old grant revoked and the new one given in one transaction, as anonymous roles' `ChangeAsync`
  is. Giving a role a principal already holds there answers the existing member (`IRoleCatalog.GrantAsync` is
  idempotent on role, principal and scope key).
- Anonymous visitors take the same checks as the Anonymous access page (`AnonymousGrants`): the place must be listed for
  `GrantPurposes.Anonymous`, and every allow rule limited to it. A host that offers no role to `Anonymous` never sees it.
- Answers: 404 for a scope the host doesn't know, 403 without `Read` (or `Edit` for a write), 400 for a role the scope
  doesn't offer to that kind of principal, 409 (`member_refused`, the host's reason as the message) when the host
  refuses this principal (an agent can't be a scope's admin), and the usual `principal_not_found`.
- In the security log as today (`grant.added`, `grant.removed`), with the scope key.

## What the host gives

AbpGuard.Contracts gains one seam, required for the API to answer, and one optional:

```csharp
public interface IScopeMembership
{
    /// <summary>The scope by its key: null when this host doesn't keep it (404; the next implementation is asked).</summary>
    Task<ScopeMembershipInfo?> FindAsync(string scopeKey, CancellationToken ct);

    /// <summary>What the person asking may do there: read the members, change them.</summary>
    Task<ScopeMemberAccess> AccessAsync(string scopeKey, CancellationToken ct);

    /// <summary>A reason to refuse giving this role to this principal (shown as the message), or null.</summary>
    Task<string?> RefuseAsync(string scopeKey, string roleKey, PrincipalType type, Guid principalId, CancellationToken ct);
}

public sealed record ScopeMembershipInfo(JsonObject Scope, string Label, IReadOnlyList<ScopeRoleOption> Roles);
public sealed record ScopeRoleOption(string Key, IReadOnlySet<PrincipalType> Subjects);
public sealed record ScopeMemberAccess(bool Read, bool Edit);

/// <summary>A host's own data on a member (a contractor's company), kept beside the grant, in the same transaction.</summary>
public interface IScopeMemberDetails
{
    Task<IReadOnlyDictionary<Guid, JsonObject>> ReadAsync(string scopeKey, IReadOnlyList<GrantInfo> members, CancellationToken ct);
    Task SaveAsync(string scopeKey, GrantInfo member, JsonObject details, CancellationToken ct);
    Task RemovedAsync(string scopeKey, GrantInfo member, CancellationToken ct);
}
```

- `Scope` is what the grant carries for the role's `${grant.*}` placeholders (`{"projectId": …}`).
- Several `IScopeMembership` may be registered (projects, asset schemas): the first that knows the key answers.
- `AccessAsync` is the host's rule. One host lets those who may `manage` the project; another lets a unit's manager or
  an org admin. Site admins (`guard.site.admin`) may always read and edit.
- `RefuseAsync` holds the rules a role's subjects can't say: no admin role for an agent's account, a contractor role
  only for accounts outside the company.
- `IScopeMemberDetails` adds `details` to each row and takes the `details` of a `POST` or `PUT`. AbpGuard never reads
  them; the host validates them and throws a `UserFriendlyException` to refuse. Removing a member calls `RemovedAsync`.

## In the guard area (@abpjs/ui, after this)

`ScopeMembersScreen({ scopeKey })` lists the members (a person, a group, anonymous visitors), picks people and groups
from AbpGuard's own lists, changes a role inline and removes one, with the step-up as usual. Two slots take the host's
details: `guard.members.add.fields` (in the add dialog, `{ scopeKey, register }`) and `guard.members.row.panel` (under a
row, `{ scopeKey, member, reload }`).

## Questions for review

1. **Roles as members.** The project-settings proposal says "a person, group, role or anonymous". Grants have no role
   principal (`PrincipalType` is Account, Group, Anonymous), so a role can't be a member. Proposed: leave it out; a
   group does the same job. Agreed?
2. **Paging.** `GET` answers every member at once. A unit of thousands of people would want pages. Proposed: no paging
   now (a scope's grants, not its people through groups), and `?search=` later if a host needs it.
3. **Who reads.** Should reading need `Read` from the host, or is anyone who may read the scope allowed to see its
   members? Proposed: the host's `Read`, so a host can keep members to its admins.
4. **Details at add time.** A contractor's company comes with the add. Is one `details` object on `POST`/`PUT`
   enough, or does a host need to refuse before the grant is made (then `RefuseAsync` gets the details too)?

## Not in this release

Paging and search; a member's history; members through groups ("everyone who can see this"), which is Guard's
"Effective access", not this list.
