using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>The host switches a service account off and on again without HTTP (0.10.0): a retired agent's, say.</summary>
public sealed partial class GuardAloneTests
{
    [Fact]
    public async Task The_host_deactivates_a_service_account_or_an_agents_and_its_token_stops_until_its_activated()
    {
        HttpClient http = Client();
        using IServiceScope scope = _factory!.Services.CreateScope();
        IServiceAccounts accounts = scope.ServiceProvider.GetRequiredService<IServiceAccounts>();
        IAccountLookup lookup = scope.ServiceProvider.GetRequiredService<IAccountLookup>();
        AccountInfo robot = await accounts.CreateAsync(new ServiceAccountInput("switch-robot"));
        AccountInfo agent = await accounts.CreateAsync(new ServiceAccountInput("switch-agent") { Agent = true });
        string secret = (await accounts.CreateTokenAsync(new ServiceAccountTokenInput(robot.Id, "nightly", 7))).Secret;

        async Task<HttpStatusCode> MeAsync()
        {
            using HttpRequestMessage me = new(HttpMethod.Get, "/api/guard/me");
            me.Headers.Authorization = new("Bearer", secret);
            return (await http.SendAsync(me)).StatusCode;
        }

        Assert.Equal(HttpStatusCode.OK, await MeAsync());

        // Off: inactive, and its token stops with it; asking twice changes nothing more.
        Assert.False((await accounts.DeactivateAsync(robot.Id)).IsActive);
        Assert.False((await accounts.DeactivateAsync(robot.Id)).IsActive);
        Assert.False((await lookup.GetAsync(robot.Id))!.IsActive);
        Assert.Equal(HttpStatusCode.Unauthorized, await MeAsync());

        // On again: the token wasn't revoked, so it works again.
        Assert.True((await accounts.ActivateAsync(robot.Id)).IsActive);
        Assert.Equal(HttpStatusCode.OK, await MeAsync());

        // An agent's too, which the admin page leaves to where agents are managed; never a person's.
        Assert.False((await accounts.DeactivateAsync(agent.Id)).IsActive);
        Assert.True((await accounts.ActivateAsync(agent.Id)).IsActive);
        AccountInfo admin = (await lookup.FindByUsernameAsync("admin"))!;
        Volo.Abp.UserFriendlyException person = await Assert.ThrowsAsync<Volo.Abp.UserFriendlyException>(() => accounts.DeactivateAsync(admin.Id));
        Assert.Contains("Only a service account", person.Message);
        Assert.True((await lookup.GetAsync(admin.Id))!.IsActive);
        await Assert.ThrowsAsync<Volo.Abp.Domain.Entities.EntityNotFoundException>(() => accounts.DeactivateAsync(Guid.NewGuid()));

        // Audited once each way, as the admin page's are.
        await using NpgsqlConnection connection = new($"{Server};Database={_database}");
        await connection.OpenAsync();
        await using NpgsqlCommand audit = new(
            "SELECT string_agg(\"Type\", ',' ORDER BY \"Time\") FROM guard.security_events WHERE \"TargetName\" = 'switch-robot' AND \"Type\" LIKE 'account.%activated'", connection);
        Assert.Equal("account.deactivated,account.activated", await audit.ExecuteScalarAsync());
    }
}
