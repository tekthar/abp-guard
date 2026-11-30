using System.Text.Json.Nodes;

namespace AbpGuard;

/// <summary>
/// A host's scope whose members AbpGuard.HttpApi serves (0.10.0, <c>api/guard/scopes/{scopeKey}/members</c>): a project,
/// an org unit, a team, kept as grants on its scope key. The host says what the scope is, which roles it offers, who may
/// read and change its members, and what it refuses; AbpGuard checks the roles, writes the grants and logs them. Several
/// may be registered (projects, schemas): the first that knows a key answers for it.
/// </summary>
public interface IScopeMembership
{
    /// <summary>The scope by its key, or null when this host doesn't keep it (the next one is asked; none: 404).</summary>
    Task<ScopeMembershipInfo?> FindAsync(string scopeKey, CancellationToken cancellationToken = default);

    /// <summary>What the person asking may do there: read its members, change them, and which roles they may give.</summary>
    Task<ScopeMemberAccess> AccessAsync(string scopeKey, CancellationToken cancellationToken = default);

    /// <summary>
    /// Before anything is written: a reason to refuse this change, shown as the message of a 409 (<c>member_refused</c>),
    /// or null. Asked for every write, with the details sent; <see cref="ScopeMemberChange.After"/> is null here.
    /// </summary>
    Task<string?> RefuseAsync(string scopeKey, ScopeMemberChange change, CancellationToken cancellationToken = default);

    /// <summary>
    /// Every write, inside its unit of work, after the grant is written and before it's committed: the host keeps its own
    /// rows beside the grants (a contractor's company, a unit's manager), written through ABP so they join the unit of
    /// work. A throw undoes the grant; a <c>UserFriendlyException</c> is the reader's message.
    /// </summary>
    Task AppliedAsync(string scopeKey, ScopeMemberChange change, CancellationToken cancellationToken = default) => Task.CompletedTask;

    /// <summary>The host's details for members' rows, by grant id (a contractor's company); none by default.</summary>
    Task<IReadOnlyDictionary<Guid, JsonObject>> DetailsAsync(string scopeKey, IReadOnlyList<GrantInfo> members, CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyDictionary<Guid, JsonObject>>(new Dictionary<Guid, JsonObject>());

    /// <summary>
    /// The people and groups a scope's editor found to add (0.11.0, <c>members/candidates</c>), narrowed by the host: a
    /// unit's manager sees only the company's people, say. AbpGuard has already left out accounts that aren't active,
    /// merged or erased accounts, and service accounts other than agents. All of them by default.
    /// </summary>
    Task<IReadOnlyList<ScopeMemberPrincipal>> FilterCandidatesAsync(string scopeKey, IReadOnlyList<ScopeMemberPrincipal> found, CancellationToken cancellationToken = default) =>
        Task.FromResult(found);
}

/// <summary>
/// A scope: what its grants carry for their roles' <c>${grant.*}</c> placeholders (<c>{"projectId": …}</c>), its name in
/// the reader's language, and the roles it offers.
/// </summary>
public sealed record ScopeMembershipInfo(JsonObject Scope, string Label, IReadOnlyList<ScopeRoleOption> Roles);

/// <summary>A role a scope offers, by its key, and who may be given it there (accounts, groups, anonymous visitors).</summary>
public sealed record ScopeRoleOption(string Key, IReadOnlySet<PrincipalType> Subjects)
{
    /// <summary>The role's name in the reader's language, when the host names it (a feature's role); the role's own when null.</summary>
    public string? Name { get; init; }

    /// <summary>What it lets members do, in the reader's language; the role's own when null.</summary>
    public string? Description { get; init; }
}

/// <summary>
/// What the person asking may do in a scope. <see cref="Gives"/>: the role keys they may give, change a member to or
/// from, and take back; null for every role the scope offers. Site admins may always read, change and give every role.
/// </summary>
public sealed record ScopeMemberAccess(bool Read, bool Edit, IReadOnlySet<string>? Gives = null)
{
    public static readonly ScopeMemberAccess None = new(false, false);
}

/// <summary>A write to a scope's members: a role given, a member's role or details changed, or a role taken back.</summary>
public enum ScopeMemberChangeKind
{
    Add,
    Change,
    Remove,
}

/// <summary>
/// Who a change is about: an account (an agent's, or a service account, as AbpGuard knows it), a group, or anonymous
/// visitors (<see cref="GuardConstants.AnonymousId"/>).
/// </summary>
public sealed record ScopeMemberPrincipal(PrincipalType Type, Guid Id, string Name, bool IsAgent = false, bool IsService = false);

/// <summary>
/// One write. <see cref="Before"/> is the grant as it was (Change, Remove); <see cref="After"/> as it is (Add, Change),
/// null when asked before it's written. A change of role is a new grant, so Before and After have different ids; a
/// change of details or end alone keeps the grant. <see cref="Details"/> is what the reader sent, for the host's rows.
/// </summary>
public sealed record ScopeMemberChange(
    ScopeMemberChangeKind Kind,
    ScopeMemberPrincipal Principal,
    string? OldRoleKey,
    string? NewRoleKey,
    GrantInfo? Before,
    GrantInfo? After,
    JsonObject? Details);
