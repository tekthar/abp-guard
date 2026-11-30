using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using AbpGuard.Acting;
using Volo.Abp;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>
/// A scope's members (0.10.0) through the host's <see cref="IScopeMembership"/>: who may read and change them, the roles
/// a caller may give, the host's refusal before anything is written, and its applied call inside the grant's unit of
/// work, whose throw leaves no grant behind.
/// </summary>
public sealed partial class SecurityTests
{
    [Fact]
    public async Task A_scopes_members_follow_the_hosts_rules_and_a_failed_applied_call_leaves_no_grant()
    {
        TestSubjects.EnsureRegistered();
        Session admin = await SignInAsync("admin", AdminPassword);
        string rule = """{"action":"read","subject":"Page","conditions":{"placeId":"${grant.placeId}"}}""";
        await CreateRoleAsync(admin, "unit-manager", rule);
        await CreateRoleAsync(admin, "unit-member", rule);
        Guid viewerRole = await CreateRoleAsync(admin, "unit-viewer", rule);
        Guid manager = await CreateAccountAsync(admin, "unit-boss", "unit-boss@example.test");
        Guid sam = await CreateAccountAsync(admin, "unit-sam", "unit-sam@example.test");
        Guid lee = await CreateAccountAsync(admin, "unit-lee", "unit-lee@example.test");
        await CreateAccountAsync(admin, "unit-stranger", "unit-stranger@example.test");
        Guid place = Guid.NewGuid();
        Units.Place = place;
        Units.Manager = manager;
        string key = Uri.EscapeDataString($"unit:{place}");
        GrantScopeOption open = new($"unit:{place}", new JsonObject { ["placeId"] = place.ToString() }, "Ops", [viewerRole]) { Subjects = ["Page"] };
        await using WebApplicationFactory<Program> host = _factory!.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.AddTransient<IScopeMembership, Units>();
            s.AddSingleton<IGrantScopeCatalog>(new Places(open));
        }));
        Session a = await SignInOnAsync(host, "admin", AdminPassword);

        // A site admin reads and may give every role; a scope no host keeps is 404.
        (HttpStatusCode code, string body) = await a.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{key}/members");
        Assert.True(code == HttpStatusCode.OK, body);
        JsonElement view = JsonDocument.Parse(body).RootElement;
        Assert.Equal("Ops", view.GetProperty("label").GetString());
        Assert.True(view.GetProperty("canEdit").GetBoolean());
        Assert.All(view.GetProperty("roles").EnumerateArray(), r => Assert.True(r.GetProperty("mayGive").GetBoolean()));
        Assert.Equal("Manager", view.GetProperty("roles").EnumerateArray().First(r => r.GetProperty("key").GetString() == "unit-manager").GetProperty("name").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await a.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{Uri.EscapeDataString("unit:nowhere")}/members")).Code);

        // Given by the admin: the manager; a repeat answers the same member; a role a group can't have is 400.
        (code, body) = await a.SendAsync(HttpMethod.Post, $"/api/guard/scopes/{key}/members", new { roleKey = "unit-manager", principalType = "Account", principalId = manager });
        Assert.True(code == HttpStatusCode.OK, body);
        Guid managerGrant = JsonDocument.Parse(body).RootElement.GetProperty("grantId").GetGuid();
        (code, body) = await a.SendAsync(HttpMethod.Post, $"/api/guard/scopes/{key}/members", new { roleKey = "unit-manager", principalType = "Account", principalId = manager });
        Assert.Equal(managerGrant, JsonDocument.Parse(body).RootElement.GetProperty("grantId").GetGuid());
        Assert.Equal(HttpStatusCode.BadRequest, (await a.SendAsync(HttpMethod.Post, $"/api/guard/scopes/{key}/members",
            new { roleKey = "unit-manager", principalType = "Group", principalId = Guid.NewGuid() })).Code);

        // Anonymous visitors need no id: AbpGuard's own, through the anonymous checks.
        (code, body) = await a.SendAsync(HttpMethod.Post, $"/api/guard/scopes/{key}/members", new { roleKey = "unit-viewer", principalType = "Anonymous" });
        Assert.True(code == HttpStatusCode.OK, body);
        Assert.Equal(GuardConstants.AnonymousId, JsonDocument.Parse(body).RootElement.GetProperty("principalId").GetGuid());
        Guid anonymousGrant = JsonDocument.Parse(body).RootElement.GetProperty("grantId").GetGuid();

        // An end for anonymous visitors is kept as asked.
        DateTime ends = DateTime.UtcNow.AddDays(30).Date;
        (code, body) = await a.SendAsync(HttpMethod.Put, $"/api/guard/scopes/{key}/members/{anonymousGrant}", new { roleKey = "unit-viewer", validUntil = ends });
        Assert.True(code == HttpStatusCode.OK, body);
        Assert.Equal(ends, JsonDocument.Parse(body).RootElement.GetProperty("validUntil").GetDateTime().ToUniversalTime());

        // The manager may give member and viewer only, and may not touch the manager's grant.
        Session m = await SignInOnAsync(host, "unit-boss", Password);
        (code, body) = await m.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{key}/members");
        Assert.True(code == HttpStatusCode.OK, body);
        Dictionary<string, bool> gives = JsonDocument.Parse(body).RootElement.GetProperty("roles").EnumerateArray()
            .ToDictionary(r => r.GetProperty("key").GetString()!, r => r.GetProperty("mayGive").GetBoolean());
        Assert.False(gives["unit-manager"]);
        Assert.True(gives["unit-member"]);
        Assert.Equal(HttpStatusCode.Forbidden, (await m.SendAsync(HttpMethod.Post, $"/api/guard/scopes/{key}/members",
            new { roleKey = "unit-manager", principalType = "Account", principalId = sam })).Code);
        Assert.Equal(HttpStatusCode.Forbidden, (await m.SendAsync(HttpMethod.Delete, $"/api/guard/scopes/{key}/members/{managerGrant}")).Code);

        // A member with the host's details; a change of role is a new grant, the host told of both.
        (code, body) = await m.SendAsync(HttpMethod.Post, $"/api/guard/scopes/{key}/members",
            new { roleKey = "unit-member", principalType = "Account", principalId = sam, details = new { company = "Acme" } });
        Assert.True(code == HttpStatusCode.OK, body);
        JsonElement samRow = JsonDocument.Parse(body).RootElement;
        Assert.Equal("Acme", samRow.GetProperty("details").GetProperty("company").GetString());
        Guid samGrant = samRow.GetProperty("grantId").GetGuid();
        (code, body) = await m.SendAsync(HttpMethod.Put, $"/api/guard/scopes/{key}/members/{samGrant}", new { roleKey = "unit-viewer" });
        Assert.True(code == HttpStatusCode.OK, body);
        Guid samViewer = JsonDocument.Parse(body).RootElement.GetProperty("grantId").GetGuid();
        Assert.NotEqual(samGrant, samViewer);
        ScopeMemberChange changed = Units.Applied.Last();
        Assert.Equal((ScopeMemberChangeKind.Change, "unit-member", "unit-viewer", samGrant, samViewer),
            (changed.Kind, changed.OldRoleKey, changed.NewRoleKey, changed.Before!.Id, changed.After!.Id));

        // A new end alone is a new grant with the role kept; the old one is gone. A PUT that changes nothing writes nothing.
        (code, body) = await m.SendAsync(HttpMethod.Put, $"/api/guard/scopes/{key}/members/{samViewer}", new { roleKey = "unit-viewer", validUntil = ends });
        Assert.True(code == HttpStatusCode.OK, body);
        JsonElement ended = JsonDocument.Parse(body).RootElement;
        Guid samEnds = ended.GetProperty("grantId").GetGuid();
        Assert.NotEqual(samViewer, samEnds);
        Assert.Equal(("unit-viewer", ends), (ended.GetProperty("roleKey").GetString(), ended.GetProperty("validUntil").GetDateTime().ToUniversalTime()));
        Assert.Equal(HttpStatusCode.NotFound, (await m.SendAsync(HttpMethod.Put, $"/api/guard/scopes/{key}/members/{samViewer}", new { roleKey = "unit-viewer" })).Code);
        int told = Units.Applied.Count;
        (code, body) = await m.SendAsync(HttpMethod.Put, $"/api/guard/scopes/{key}/members/{samEnds}", new { roleKey = "unit-viewer" });
        Assert.Equal(samEnds, JsonDocument.Parse(body).RootElement.GetProperty("grantId").GetGuid());
        Assert.Equal(told, Units.Applied.Count);
        samViewer = samEnds;

        // The host refuses before anything is written (409), and a throw in its applied call undoes the grant.
        (code, body) = await m.SendAsync(HttpMethod.Post, $"/api/guard/scopes/{key}/members",
            new { roleKey = "unit-member", principalType = "Account", principalId = lee, details = new { company = "Blocked" } });
        Assert.True(code == HttpStatusCode.Conflict, body);
        Assert.Contains("member_refused", body);
        (code, body) = await m.SendAsync(HttpMethod.Post, $"/api/guard/scopes/{key}/members",
            new { roleKey = "unit-member", principalType = "Account", principalId = lee, details = new { company = "Boom" } });
        Assert.True(code == HttpStatusCode.BadRequest, body);
        (code, body) = await a.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{key}/members");
        Assert.DoesNotContain(JsonDocument.Parse(body).RootElement.GetProperty("members").EnumerateArray(), r => r.GetProperty("principalId").GetGuid() == lee);

        // Taken back by the manager; the host is told; someone the host gives nothing may not read.
        Assert.Equal(HttpStatusCode.NoContent, (await m.SendAsync(HttpMethod.Delete, $"/api/guard/scopes/{key}/members/{samViewer}")).Code);
        Assert.Equal(ScopeMemberChangeKind.Remove, Units.Applied.Last().Kind);
        Session s = await SignInOnAsync(host, "unit-stranger", Password);
        Assert.Equal(HttpStatusCode.Forbidden, (await s.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{key}/members")).Code);
        Assert.Contains("grant.removed", await EventTypesAsync("grant."));
    }

    [Fact]
    public async Task A_scopes_editors_find_active_people_and_groups_to_add_and_no_one_else_may_search()
    {
        TestSubjects.EnsureRegistered();
        Session admin = await SignInAsync("admin", AdminPassword);
        string rule = """{"action":"read","subject":"Page","conditions":{"placeId":"${grant.placeId}"}}""";
        await CreateRoleAsync(admin, "unit-manager", rule);
        await CreateRoleAsync(admin, "unit-member", rule);
        await CreateRoleAsync(admin, "unit-viewer", rule);
        Guid manager = await CreateAccountAsync(admin, "cand-boss", "cand-boss@example.test");
        Guid amy = await CreateAccountAsync(admin, "cand-amy", "Cand-Amy@Example.test");
        Guid bob = await CreateAccountAsync(admin, "cand-bob", "cand-bob@example.test");
        Guid gone = await CreateAccountAsync(admin, "cand-gone", "cand-gone@example.test");
        Guid hidden = await CreateAccountAsync(admin, "cand-hidden", "cand-hidden@example.test");
        await CreateAccountAsync(admin, "cand-stranger", "cand-stranger@example.test");
        (HttpStatusCode code, string body) = await admin.SendAsync(HttpMethod.Post, $"/api/guard/accounts/{gone}/deactivate");
        Assert.True(code == HttpStatusCode.OK || code == HttpStatusCode.NoContent, body);
        (code, body) = await admin.SendAsync(HttpMethod.Post, "/api/guard/groups", new { name = "cand-team", description = (string?)null, directoryId = (Guid?)null });
        Assert.True(code == HttpStatusCode.OK, body);
        Guid team = JsonDocument.Parse(body).RootElement.GetProperty("id").GetGuid();
        Guid place = Guid.NewGuid(), other = Guid.NewGuid();
        Units.Place = place;
        Units.Other = other;
        Units.Manager = manager;
        string key = Uri.EscapeDataString($"unit:{place}"), otherKey = Uri.EscapeDataString($"unit:{other}");
        await using WebApplicationFactory<Program> host = _factory!.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddTransient<IScopeMembership, Units>()));
        Guid robot, agent;
        using (IServiceScope scope = host.Services.CreateScope())
        {
            IServiceAccounts accounts = scope.ServiceProvider.GetRequiredService<IServiceAccounts>();
            robot = (await accounts.CreateAsync(new ServiceAccountInput("cand-robot") { DisplayName = "Cand Robot" })).Id;
            agent = (await accounts.CreateAsync(new ServiceAccountInput("cand-agent") { DisplayName = "Cand Agent", Agent = true })).Id;
        }

        async Task<(List<JsonElement> Accounts, List<JsonElement> Groups)> FindAsync(Session who, string scopeKey, string search, string? type = null)
        {
            string url = $"/api/guard/scopes/{scopeKey}/members/candidates?search={Uri.EscapeDataString(search)}" + (type is null ? "" : $"&type={type}");
            (HttpStatusCode c, string b) = await who.SendAsync(HttpMethod.Get, url);
            Assert.True(c == HttpStatusCode.OK, $"{c} {b}");
            JsonElement root = JsonDocument.Parse(b).RootElement;
            return ([.. root.GetProperty("accounts").EnumerateArray()], [.. root.GetProperty("groups").EnumerateArray()]);
        }

        static List<Guid> Ids(List<JsonElement> rows) => [.. rows.Select(r => r.GetProperty("id").GetGuid())];

        // A site admin finds the active people and agents, not the deactivated account or a plain service account; and
        // the group. The host's filter keeps "hidden" out. No address is said.
        Session a = await SignInOnAsync(host, "admin", AdminPassword);
        (List<JsonElement> people, List<JsonElement> groups) = await FindAsync(a, key, "cand");
        Assert.Contains(amy, Ids(people));
        Assert.Contains(bob, Ids(people));
        Assert.Contains(agent, Ids(people));
        Assert.DoesNotContain(gone, Ids(people));
        Assert.DoesNotContain(robot, Ids(people));
        Assert.DoesNotContain(hidden, Ids(people));
        Assert.True(people.Single(p => p.GetProperty("id").GetGuid() == agent).GetProperty("isAgent").GetBoolean());
        Assert.All(people, p => Assert.False(p.TryGetProperty("email", out _)));
        Assert.Contains(team, Ids(groups));

        // An exact username first; an address only as the whole of it, in any case; one character finds nothing.
        Assert.Equal(bob, Ids((await FindAsync(a, key, "cand-bob")).Accounts)[0]);
        Assert.Equal([amy], Ids((await FindAsync(a, key, "cand-amy@example.TEST")).Accounts));
        Assert.Empty((await FindAsync(a, key, "@example.test")).Accounts);
        Assert.Empty((await FindAsync(a, key, "c")).Accounts);
        Assert.Empty((await FindAsync(a, key, "cand", "Account")).Groups);
        Assert.Empty((await FindAsync(a, key, "cand", "Group")).Accounts);
        Assert.Equal(HttpStatusCode.BadRequest, (await a.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{key}/members/candidates?search=cand&type=Anonymous")).Code);
        Assert.Equal(HttpStatusCode.NotFound,
            (await a.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{Uri.EscapeDataString("unit:nowhere")}/members/candidates?search=cand")).Code);

        // The manager may search the place they manage, not another place, and a stranger nowhere.
        Session m = await SignInOnAsync(host, "cand-boss", Password);
        Assert.Contains(amy, Ids((await FindAsync(m, key, "cand")).Accounts));
        Assert.Equal(HttpStatusCode.Forbidden, (await m.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{otherKey}/members/candidates?search=cand")).Code);
        Session s = await SignInOnAsync(host, "cand-stranger", Password);
        Assert.Equal(HttpStatusCode.Forbidden, (await s.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{key}/members/candidates?search=cand")).Code);

        // A caller's searches are counted: past 60 a minute, 429.
        HttpStatusCode last = HttpStatusCode.OK;
        for (int i = 0; i < 62 && last == HttpStatusCode.OK; i++)
        {
            last = (await m.SendAsync(HttpMethod.Get, $"/api/guard/scopes/{key}/members/candidates?search=cand")).Code;
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, last);
    }

    /// <summary>A host's units: a manager gives members and viewers; a contractor's company is the host's detail.</summary>
    private sealed class Units(ActingContext acting) : IScopeMembership
    {
        public static Guid Place { get; set; }

        /// <summary>Another unit, which the manager doesn't manage.</summary>
        public static Guid Other { get; set; }

        public static Guid Manager { get; set; }
        public static ConcurrentQueue<ScopeMemberChange> Applied { get; } = new();
        private static readonly ConcurrentDictionary<Guid, JsonObject> Details = new();

        public Task<ScopeMembershipInfo?> FindAsync(string scopeKey, CancellationToken cancellationToken = default) =>
            Task.FromResult(scopeKey == $"unit:{Place}" || scopeKey == $"unit:{Other}"
                ? new ScopeMembershipInfo(new JsonObject { ["placeId"] = scopeKey[5..] }, "Ops",
                [
                    new ScopeRoleOption("unit-manager", new HashSet<PrincipalType> { PrincipalType.Account }) { Name = "Manager" },
                    new ScopeRoleOption("unit-member", new HashSet<PrincipalType> { PrincipalType.Account, PrincipalType.Group }),
                    new ScopeRoleOption("unit-viewer", new HashSet<PrincipalType> { PrincipalType.Account, PrincipalType.Group, PrincipalType.Anonymous }),
                ])
                : null);

        public Task<ScopeMemberAccess> AccessAsync(string scopeKey, CancellationToken cancellationToken = default) =>
            Task.FromResult(acting.SubjectId == Manager && scopeKey == $"unit:{Place}"
                ? new ScopeMemberAccess(true, true, new HashSet<string> { "unit-member", "unit-viewer" })
                : ScopeMemberAccess.None);

        public Task<string?> RefuseAsync(string scopeKey, ScopeMemberChange change, CancellationToken cancellationToken = default) =>
            Task.FromResult(change.Details?["company"]?.GetValue<string>() == "Blocked" ? "That company can't have members here." : null);

        public Task AppliedAsync(string scopeKey, ScopeMemberChange change, CancellationToken cancellationToken = default)
        {
            if (change.Details?["company"]?.GetValue<string>() == "Boom")
            {
                throw new UserFriendlyException("The host's rows couldn't be written.");
            }

            if (change.After is { } after && change.Details is { } details)
            {
                Details[after.Id] = (JsonObject)details.DeepClone();
            }

            Applied.Enqueue(change);
            return Task.CompletedTask;
        }

        /// <summary>The host keeps some people out of reach: anyone named "hidden".</summary>
        public Task<IReadOnlyList<ScopeMemberPrincipal>> FilterCandidatesAsync(string scopeKey, IReadOnlyList<ScopeMemberPrincipal> found,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ScopeMemberPrincipal>>([.. found.Where(p => !p.Name.Contains("hidden", StringComparison.OrdinalIgnoreCase))]);

        public Task<IReadOnlyDictionary<Guid, JsonObject>> DetailsAsync(string scopeKey, IReadOnlyList<GrantInfo> members, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyDictionary<Guid, JsonObject>>(members.Where(g => Details.ContainsKey(g.Id)).ToDictionary(g => g.Id, g => Details[g.Id]));
    }
}
