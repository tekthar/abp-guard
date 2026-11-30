using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using AbpGuard.Acting;
using AbpGuard.Domain;
using AbpGuard.Services;
using Volo.Abp;

namespace AbpGuard.Controllers;

/// <summary>One member of a scope: a role given to an account, a group or anonymous visitors, and the host's details on it.</summary>
public sealed record ScopeMemberDto(
    Guid GrantId, string RoleKey, string RoleName, string PrincipalType, Guid PrincipalId, string PrincipalName, DateTime? ValidUntil, DateTime CreatedAt,
    JsonObject? Details);

/// <summary>A role the scope offers: its name and description in the reader's language, who may have it, and whether the reader may give it.</summary>
public sealed record ScopeRoleDto(string Key, string Name, string? Description, List<string> Subjects, bool MayGive);

/// <summary>A scope's members (0.10.0): the scope's name, its grants, the roles it offers, and whether the reader may change them.</summary>
public sealed record ScopeMembersDto(string ScopeKey, string Label, List<ScopeMemberDto> Members, List<ScopeRoleDto> Roles, bool CanEdit);

/// <summary>A role to give: to an account or a group by id, or to anonymous visitors (no id); its end, and the host's details.</summary>
public sealed record AddScopeMemberInput(string RoleKey, string PrincipalType, Guid? PrincipalId, DateTime? ValidUntil, JsonObject? Details);

/// <summary>A member's role, its end (kept when null), and the host's details.</summary>
public sealed record ChangeScopeMemberInput(string RoleKey, DateTime? ValidUntil, JsonObject? Details);

/// <summary>An account a scope's editor may add (0.11.0): who it is, no address; whether it's an agent.</summary>
public sealed record ScopeCandidateAccountDto(Guid Id, string Username, string DisplayName, bool IsAgent);

/// <summary>A group a scope's editor may add (0.11.0).</summary>
public sealed record ScopeCandidateGroupDto(Guid Id, string Name);

/// <summary>People and groups to add to a scope (0.11.0), 20 of each at most, the closest first.</summary>
public sealed record ScopeCandidatesDto(List<ScopeCandidateAccountDto> Accounts, List<ScopeCandidateGroupDto> Groups);

/// <summary>
/// A scope's members, for the host's scopes (0.10.0): a project's, a unit's, a team's people, as grants on its scope key
/// (<c>project:{id}</c>, URL-encoded). Who may read and change them, and which roles they may give, is the host's
/// <see cref="IScopeMembership"/>; site admins always may. Changes are a step-up (<c>members</c>) and in the security log.
/// </summary>
[Route("api/guard/scopes/{scopeKey}/members")]
[Authorize]
public class ScopeMembersController(ScopeMembers members, IGuardSiteDefaults site) : GuardControllerBase
{
    [HttpGet]
    public async Task<ScopeMembersDto> List(string scopeKey, CancellationToken cancellationToken) =>
        ToDto(await members.ReadAsync(scopeKey, await SiteAdminAsync(cancellationToken), cancellationToken));

    /// <summary>Gives a role; a role the principal already holds there answers that member (and saves the details sent).</summary>
    [HttpPost]
    [StepUp(StepUpCategories.Members)]
    public async Task<ScopeMemberDto> Add(string scopeKey, [FromBody] AddScopeMemberInput input, CancellationToken cancellationToken)
    {
        bool admin = await SiteAdminAsync(cancellationToken);
        GrantInfo grant = await members.AddAsync(scopeKey, input.RoleKey, TypeOf(input.PrincipalType), input.PrincipalId, input.ValidUntil, input.Details,
            CurrentAccountId, admin, cancellationToken);
        return MemberOf(await members.ReadAsync(scopeKey, admin, cancellationToken), grant.Id);
    }

    /// <summary>Changes a member's role, its end or their details: a new role or end is a new grant, in one step.</summary>
    [HttpPut("{grantId:guid}")]
    [StepUp(StepUpCategories.Members)]
    public async Task<ScopeMemberDto> Change(string scopeKey, Guid grantId, [FromBody] ChangeScopeMemberInput input, CancellationToken cancellationToken)
    {
        bool admin = await SiteAdminAsync(cancellationToken);
        GrantInfo grant = await members.ChangeAsync(scopeKey, grantId, input.RoleKey, input.ValidUntil, input.Details, CurrentAccountId, admin, cancellationToken);
        return MemberOf(await members.ReadAsync(scopeKey, admin, cancellationToken), grant.Id);
    }

    /// <summary>
    /// People and groups to add (0.11.0), for whoever may change the members: active accounts by username, names or their
    /// whole email address, and groups by name, from two characters; <c>type</c> is Account or Group, both when absent.
    /// 60 searches a minute for each caller.
    /// </summary>
    [HttpGet("candidates")]
    public async Task<ScopeCandidatesDto> Candidates(string scopeKey, [FromQuery] string? search, [FromQuery] string? type, CancellationToken cancellationToken)
    {
        PrincipalType? kind = string.IsNullOrWhiteSpace(type) ? null
            : Enum.TryParse(type, ignoreCase: true, out PrincipalType parsed) && parsed is PrincipalType.Account or PrincipalType.Group ? parsed
            : throw new UserFriendlyException("Search for type Account or Group, or leave type out for both: anonymous visitors are added without a search.");
        IReadOnlyList<ScopeCandidate> found = await members.CandidatesAsync(scopeKey, search, kind, CurrentAccountId, await SiteAdminAsync(cancellationToken),
            cancellationToken);
        return new ScopeCandidatesDto(
            [.. found.Where(c => c.Type == PrincipalType.Account).Select(c => new ScopeCandidateAccountDto(c.Id, c.Username ?? "", c.Name, c.IsAgent))],
            [.. found.Where(c => c.Type == PrincipalType.Group).Select(c => new ScopeCandidateGroupDto(c.Id, c.Name))]);
    }

    [HttpDelete("{grantId:guid}")]
    [StepUp(StepUpCategories.Members)]
    public async Task<NoContentResult> Remove(string scopeKey, Guid grantId, CancellationToken cancellationToken)
    {
        await members.RemoveAsync(scopeKey, grantId, await SiteAdminAsync(cancellationToken), cancellationToken);
        return NoContent();
    }

    private async Task<bool> SiteAdminAsync(CancellationToken cancellationToken) => (await AbilityAsync(cancellationToken)).Can("manage", "all");

    private static PrincipalType TypeOf(string type) =>
        Enum.TryParse(type, ignoreCase: true, out PrincipalType parsed) && Enum.IsDefined(parsed)
            ? parsed
            : throw new UserFriendlyException("Give the role to an Account, a Group, or Anonymous visitors.");

    private ScopeMemberDto MemberOf(ScopeMembersView view, Guid grantId) =>
        ToDto(view).Members.FirstOrDefault(m => m.GrantId == grantId) ?? throw new Volo.Abp.Domain.Entities.EntityNotFoundException(typeof(RoleGrant), grantId);

    private ScopeMembersDto ToDto(ScopeMembersView view)
    {
        string language = site.RequestLanguage;
        Dictionary<string, ScopeRoleOption> offered = view.Info.Roles.ToDictionary(r => r.Key, StringComparer.Ordinal);
        string NameOf(string key, string fallback) =>
            offered.GetValueOrDefault(key)?.Name ?? (view.Roles.GetValueOrDefault(key) is { } role ? InLanguage(role.Names, language) ?? role.Name : fallback);
        string? DescriptionOf(string key) =>
            offered.GetValueOrDefault(key)?.Description ?? (view.Roles.GetValueOrDefault(key) is { } role ? InLanguage(role.Descriptions, language) ?? role.Description : null);

        List<ScopeMemberDto> rows = view.Members
            .Select(m => new ScopeMemberDto(m.Id, m.RoleKey, NameOf(m.RoleKey, m.RoleName), m.PrincipalType.ToString(), m.PrincipalId, m.PrincipalName, m.ValidUntil,
                m.CreatedAt, view.Details.GetValueOrDefault(m.Id)))
            .ToList();
        List<ScopeRoleDto> roles = view.Info.Roles
            .Where(r => view.Roles.ContainsKey(r.Key))
            .Select(r => new ScopeRoleDto(r.Key, NameOf(r.Key, r.Key), DescriptionOf(r.Key), [.. r.Subjects.Order().Select(s => s.ToString())],
                ScopeMembers.MayGive(view.Access, r.Key)))
            .ToList();
        return new ScopeMembersDto(view.ScopeKey, view.Info.Label, rows, roles, view.Access.Edit);
    }

    /// <summary>A text in the reader's language: their language as it is ("ar-SA"), then without its region ("ar").</summary>
    private static string? InLanguage(Dictionary<string, string> texts, string language)
    {
        if (texts.Count == 0)
        {
            return null;
        }

        if (texts.TryGetValue(language, out string? exact) && !string.IsNullOrWhiteSpace(exact))
        {
            return exact;
        }

        int dash = language.IndexOf('-', StringComparison.Ordinal);
        return dash > 0 && texts.TryGetValue(language[..dash], out string? neutral) && !string.IsNullOrWhiteSpace(neutral) ? neutral : null;
    }
}
