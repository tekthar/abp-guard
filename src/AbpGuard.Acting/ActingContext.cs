using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Volo.Abp.DependencyInjection;

namespace AbpGuard.Acting;

/// <summary>How someone acts for another person.</summary>
public static class ActingModes
{
    /// <summary>Support sees the site as someone else sees it.</summary>
    public const string Impersonation = "impersonation";

    /// <summary>A person acts on someone's approvals and assignments while they're away.</summary>
    public const string Delegation = "delegation";
}

/// <summary>
/// Whose rights a request uses and who is acting. The <em>subject</em> is the account whose rights apply;
/// the <em>actor</em> is the person acting, when that's someone else, and the <em>mode</em> says how. Usually there's
/// only a subject. Worked out once per request from the access token, and the only place that reads who the token is
/// for: everything else asks this, so a token's limits can't be skipped.
/// </summary>
public sealed class ActingContext(IHttpContextAccessor http, Microsoft.Extensions.Options.IOptions<GuardNames>? names = null) : IScopedDependency
{
    /// <summary>The claim that names the actor (RFC 8693): a JSON object whose <c>sub</c> is the actor's account id.</summary>
    public const string ActClaim = "act";

    /// <summary>When the person last proved who they are, in seconds since 1970 (OpenID Connect's claim).</summary>
    public const string AuthTimeClaim = "auth_time";

    /// <summary>
    /// When the person last proved who they are strongly, in seconds since 1970: a sign-in whose second step was a passkey
    /// or the authenticator app, or a strong step-up. It ages on the same window as <see cref="AuthTimeClaim"/>.
    /// </summary>
    public const string StrongAuthTimeClaim = "strong_auth_time";

    /// <summary>
    /// When the person signed in with a recovery code, in seconds since 1970: it counts as strong for setting up a new
    /// second factor alone, so someone who lost their device isn't locked out.
    /// </summary>
    public const string RecoveryAuthTimeClaim = "recovery_auth_time";

    private readonly GuardNames _names = names?.Value ?? new GuardNames();

    private bool _read;
    private Guid? _subjectId;
    private string? _subjectName;
    private Guid? _actorId;
    private string? _mode;
    private Guid? _sessionId;
    private DateTimeOffset? _authTime;
    private DateTimeOffset? _strongAuthTime;
    private DateTimeOffset? _recoveryAuthTime;
    private Guid? _tokenId;
    private bool _tokenReadOnly;
    private IReadOnlyList<Guid>? _tokenProjects;
    private IReadOnlyList<string>? _tokenTools;

    /// <summary>The account whose rights apply; none for a visitor who isn't signed in, or work outside a request.</summary>
    public Guid? SubjectId => Read()._subjectId;

    /// <summary>The subject's username, as the token says it.</summary>
    public string? SubjectName => Read()._subjectName;

    /// <summary>The person acting for the subject, when that's someone else.</summary>
    public Guid? ActorId => Read()._actorId;

    /// <summary>How the actor acts: <see cref="ActingModes"/>.</summary>
    public string? Mode => Read()._mode;

    /// <summary>The impersonation session the token belongs to.</summary>
    public Guid? SessionId => Read()._sessionId;

    public bool SignedIn => SubjectId is not null;

    /// <summary>When the person last proved who they are: signing in, or a step-up since (the token's <c>auth_time</c>).</summary>
    public DateTimeOffset? AuthTime => Read()._authTime;

    /// <summary>When the person last proved who they are strongly (the token's <c>strong_auth_time</c>): a passkey, or the password and the app.</summary>
    public DateTimeOffset? StrongAuthTime => Read()._strongAuthTime;

    /// <summary>When the person signed in with a recovery code (the token's <c>recovery_auth_time</c>), which counts for adding a factor alone.</summary>
    public DateTimeOffset? RecoveryAuthTime => Read()._recoveryAuthTime;

    /// <summary>The personal access token the request came with, if any: it can't step up, and it may only read or only some projects.</summary>
    public Guid? TokenId => Read()._tokenId;

    /// <summary>The request may only read: a read-only token.</summary>
    public bool ReadOnly => Read()._tokenReadOnly;

    /// <summary>The projects the request is limited to, by its token; null for every project the person may use.</summary>
    public IReadOnlyList<Guid>? TokenProjects => Read()._tokenProjects;

    /// <summary>The tools the request may use, by its token (their names); null for every tool.</summary>
    public IReadOnlyList<string>? TokenTools => Read()._tokenTools;

    /// <summary>The request's address, for the security audit.</summary>
    public string? Ip => http.HttpContext?.Connection.RemoteIpAddress?.ToString();

    private ActingContext Read()
    {
        if (_read)
        {
            return this;
        }

        _read = true;
        ClaimsPrincipal? user = http.HttpContext?.User;
        if (user?.Identity?.IsAuthenticated != true)
        {
            return this;
        }

        if (Guid.TryParse(user.FindFirstValue("sub") ?? user.FindFirstValue(ClaimTypes.NameIdentifier), out Guid subject))
        {
            _subjectId = subject;
            _subjectName = user.FindFirstValue("name") ?? user.FindFirstValue(ClaimTypes.Name);
        }

        if (user.FindFirstValue(ActClaim) is { Length: > 0 } act)
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(act);
                if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("sub", out JsonElement sub)
                    && Guid.TryParse(sub.GetString(), out Guid actor))
                {
                    _actorId = actor;
                    _mode = user.FindFirstValue(_names.ModeClaim) ?? ActingModes.Impersonation;
                }
            }
            catch (JsonException)
            {
                // A token that names its actor wrongly acts for no one: the subject alone.
            }
        }

        if (Guid.TryParse(user.FindFirstValue(_names.SessionClaim), out Guid session))
        {
            _sessionId = session;
        }

        if (long.TryParse(user.FindFirstValue(AuthTimeClaim), out long seconds))
        {
            _authTime = DateTimeOffset.FromUnixTimeSeconds(seconds);
        }

        if (long.TryParse(user.FindFirstValue(StrongAuthTimeClaim), out long strong))
        {
            _strongAuthTime = DateTimeOffset.FromUnixTimeSeconds(strong);
        }

        if (long.TryParse(user.FindFirstValue(RecoveryAuthTimeClaim), out long recovery))
        {
            _recoveryAuthTime = DateTimeOffset.FromUnixTimeSeconds(recovery);
        }

        string? tokenClaim = user.FindFirstValue(_names.TokenClaim);
        if (Guid.TryParse(tokenClaim, out Guid token))
        {
            _tokenId = token;
            _tokenReadOnly = user.FindFirstValue(_names.TokenAccessClaim) != "write";
            List<Guid> projects = user.FindAll(_names.TokenProjectClaim).Select(c => Guid.TryParse(c.Value, out Guid id) ? id : Guid.Empty).ToList();
            _tokenProjects = projects.Count == 0 ? null : projects;
            List<string> tools = user.FindAll(_names.TokenToolClaim).Select(c => c.Value).ToList();
            _tokenTools = tools.Count == 0 ? null : tools;
        }
        else if (tokenClaim is not null)
        {
            // A token claim that isn't an id is no token Guard made. Read as none it would carry every right the account
            // has; instead it's a token limited to nothing: it only reads, in no resource, with no tool, and never steps up.
            _tokenId = Guid.Empty;
            _tokenReadOnly = true;
            _tokenProjects = [];
            _tokenTools = [];
        }

        return this;
    }
}

/// <summary>
/// A row that says who did something, and so also who acted for them when that was someone else. The row's
/// own column keeps the account the action counts as; these two keep the actor and the mode.
/// </summary>
public interface IActed
{
    Guid? ActingAccountId { get; set; }

    string? ActingMode { get; set; }

    /// <summary>Whether a change to the row is the act it records (a held request's decision), not only its creation.</summary>
    bool ActedOnChange => false;
}

public static class ActedRows
{
    /// <summary>
    /// Fills the actor on every row about to be saved that records an act, unless the code set it already: the rows a
    /// request adds, and the rows whose change is the act. Nothing to fill when no one acts for someone else.
    /// </summary>
    public static void Stamp(ChangeTracker changes, ActingContext? acting)
    {
        if (acting?.ActorId is not Guid actor)
        {
            return;
        }

        foreach (EntityEntry entry in changes.Entries())
        {
            if (entry.Entity is IActed acted && acted.ActingAccountId is null
                && (entry.State == EntityState.Added || (entry.State == EntityState.Modified && acted.ActedOnChange)))
            {
                acted.ActingAccountId = actor;
                acted.ActingMode = acting.Mode;
            }
        }
    }
}

/// <summary>What a change in the security audit was made to: an account, a group, a role, a directory, a plugin.</summary>
public sealed record AuditTarget(string Type, Guid? Id, string? Name);

/// <summary>
/// The security audit: every change to who may do what. Guard keeps it; other modules write to it through
/// this, as whoever the request acts as.
/// </summary>
public interface ISecurityAudit
{
    Task WriteAsync(string type, AuditTarget? target, object? detail, CancellationToken cancellationToken = default);
}
