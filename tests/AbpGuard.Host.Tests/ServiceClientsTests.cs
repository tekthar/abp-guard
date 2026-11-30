using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using AbpGuard.Domain;
using AbpGuard.Services;
using Npgsql;
using OpenIddict.Abstractions;
using Volo.Abp;
using Volo.Abp.Domain.Entities;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>
/// The host's service clients (0.11.0 step 1, docs/service-clients.md): made for a service account with a secret shown
/// once, listed and found, refused where a personal token would be, given new secrets with an overlap, kept out of
/// Guard's app lists, and deleted with their application. On the sample host's own database.
/// </summary>
public sealed partial class GuardAloneTests
{
    [Fact]
    public async Task The_host_makes_a_service_client_replaces_its_secret_and_deletes_it()
    {
        using IServiceScope scope = _factory!.Services.CreateScope();
        IServiceProvider services = scope.ServiceProvider;
        IServiceAccounts accounts = services.GetRequiredService<IServiceAccounts>();
        IServiceClients clients = services.GetRequiredService<IServiceClients>();
        IOpenIddictApplicationManager applications = services.GetRequiredService<IOpenIddictApplicationManager>();
        AccountInfo robot = await accounts.CreateAsync(new ServiceAccountInput("link-robot"));

        // Made: an ID and a secret of their shapes, the secret given once and shown in lists by its first characters.
        NewServiceClientSecret hq = await clients.CreateAsync(new ServiceClientInput(robot.Id, " acme site HQ "));
        Assert.Matches(new Regex("^svc_[a-z2-7]{20}$"), hq.Client.ClientId);
        Assert.Matches(new Regex("^gss_[A-Za-z0-9_-]{43}$"), hq.Secret);
        Assert.Equal(hq.Secret[..12], hq.Client.SecretPrefix);
        Assert.Equal(("acme site HQ", "read", robot.Id), (hq.Client.Name, hq.Client.Access, hq.Client.AccountId));
        Assert.Null(hq.Client.PreviousSecretEndsAt);
        Assert.Null(hq.Client.ResourceIds);

        // Its application: confidential, for the token endpoint's client credentials only, and kept out of Guard's app lists.
        object app = (await applications.FindByClientIdAsync(hq.Client.ClientId))!;
        Assert.Equal(OpenIddictConstants.ClientTypes.Confidential, await applications.GetClientTypeAsync(app));
        Assert.Contains(OpenIddictConstants.Permissions.GrantTypes.ClientCredentials, await applications.GetPermissionsAsync(app));
        Assert.DoesNotContain(OpenIddictConstants.Permissions.Endpoints.Authorization, await applications.GetPermissionsAsync(app));
        OAuthApps apps = services.GetRequiredService<OAuthApps>();
        Assert.DoesNotContain(await apps.ListAsync(default), a => a.ClientId == hq.Client.ClientId);
        await Assert.ThrowsAsync<EntityNotFoundException>(() => apps.DescribeAsync(hq.Client.ClientId, default));
        await Assert.ThrowsAsync<EntityNotFoundException>(() => apps.DeleteAsync(hq.Client.ClientId, default));

        // A name is the account's once, ignoring case; another is fine, and the list is by name.
        UserFriendlyException same = await Assert.ThrowsAsync<UserFriendlyException>(() => clients.CreateAsync(new ServiceClientInput(robot.Id, "ACME SITE HQ")));
        Assert.Equal(GuardErrorCodes.Conflict, same.Code);
        NewServiceClientSecret dr = await clients.CreateAsync(new ServiceClientInput(robot.Id, "acme site DR") { Access = "write" });
        Assert.Equal(["acme site DR", "acme site HQ"], (await clients.ListAsync(robot.Id)).Select(c => c.Name));
        Assert.Equal(hq.Client.Id, (await clients.FindAsync(hq.Client.ClientId))!.Id);
        Assert.Null(await clients.FindAsync("svc_nosuchclient"));

        // Refused where a personal token would be, and for accounts that hold no credentials.
        await Assert.ThrowsAsync<UserFriendlyException>(() => clients.CreateAsync(new ServiceClientInput(robot.Id, " ")));
        await Assert.ThrowsAsync<UserFriendlyException>(() => clients.CreateAsync(new ServiceClientInput(robot.Id, "admin") { Access = "admin" }));
        Assert.Contains("no tool", (await Assert.ThrowsAsync<UserFriendlyException>(() =>
            clients.CreateAsync(new ServiceClientInput(robot.Id, "tools") { Tools = ["no.such.tool"] }))).Message);
        AccountInfo agent = await accounts.CreateAsync(new ServiceAccountInput("link-agent") { Agent = true });
        Assert.Contains("agent's", (await Assert.ThrowsAsync<UserFriendlyException>(() => clients.CreateAsync(new ServiceClientInput(agent.Id, "x")))).Message);
        AccountInfo admin = (await services.GetRequiredService<IAccountLookup>().FindByUsernameAsync("admin"))!;
        await Assert.ThrowsAsync<EntityNotFoundException>(() => clients.CreateAsync(new ServiceClientInput(admin.Id, "x")));

        // As many as the site allows an account.
        GuardServiceClientOptions limits = services.GetRequiredService<IOptions<GuardOptions>>().Value.ServiceClients;
        limits.PerAccount = 2;
        try
        {
            Assert.Contains("as many as", (await Assert.ThrowsAsync<UserFriendlyException>(() => clients.CreateAsync(new ServiceClientInput(robot.Id, "third")))).Message);
        }
        finally
        {
            limits.PerAccount = 50;
        }

        // A new secret: the old one works for the overlap beside it; a second ends the first's at once.
        NewServiceClientSecret second = await clients.NewSecretAsync(hq.Client.Id);
        Assert.NotEqual(hq.Secret, second.Secret);
        Assert.InRange(second.Client.PreviousSecretEndsAt!.Value, DateTime.UtcNow.AddHours(23), DateTime.UtcNow.AddHours(25));
        Assert.Equal((SecretMatch.Current, SecretMatch.Previous), await MatchAsync(hq.Client.Id, second.Secret, hq.Secret));
        NewServiceClientSecret third = await clients.NewSecretAsync(hq.Client.Id, TimeSpan.FromHours(2));
        Assert.Equal((SecretMatch.Previous, SecretMatch.None), await MatchAsync(hq.Client.Id, second.Secret, hq.Secret));
        await Assert.ThrowsAsync<UserFriendlyException>(() => clients.NewSecretAsync(hq.Client.Id, TimeSpan.FromDays(8)));

        // Ended early by whoever switched over; again changes nothing. An overlap of zero ends the old one at once.
        await clients.EndPreviousSecretAsync(hq.Client.Id);
        await clients.EndPreviousSecretAsync(hq.Client.Id);
        Assert.Equal((SecretMatch.Current, SecretMatch.None), await MatchAsync(hq.Client.Id, third.Secret, second.Secret));
        NewServiceClientSecret leaked = await clients.NewSecretAsync(dr.Client.Id, TimeSpan.Zero);
        Assert.Null(leaked.Client.PreviousSecretEndsAt);
        Assert.Equal((SecretMatch.Current, SecretMatch.None), await MatchAsync(dr.Client.Id, leaked.Secret, dr.Secret));
        await clients.UnlockAsync(hq.Client.Id); // not locked: nothing to do

        // Switched off, no client or secret is given; what's there is still listed and deleted.
        GuardFeatures features = services.GetRequiredService<IOptions<GuardOptions>>().Value.Features;
        features.ServiceClients = false;
        try
        {
            Assert.Contains("switched off", (await Assert.ThrowsAsync<UserFriendlyException>(() => clients.CreateAsync(new ServiceClientInput(robot.Id, "off")))).Message);
            await Assert.ThrowsAsync<UserFriendlyException>(() => clients.NewSecretAsync(hq.Client.Id));
            Assert.Equal(2, (await clients.ListAsync(robot.Id)).Count);
        }
        finally
        {
            features.ServiceClients = true;
        }

        // Deleted: the application goes with it; asked again, there's nothing.
        await clients.DeleteAsync(dr.Client.Id);
        Assert.Null(await applications.FindByClientIdAsync(dr.Client.ClientId));
        Assert.Null(await clients.FindAsync(dr.Client.ClientId));
        Assert.Equal(["acme site HQ"], (await clients.ListAsync(robot.Id)).Select(c => c.Name));
        await Assert.ThrowsAsync<EntityNotFoundException>(() => clients.DeleteAsync(dr.Client.Id));

        // Each change audited once against the account, in order; nothing for what changed nothing.
        await using NpgsqlConnection connection = new($"{Server};Database={_database}");
        await connection.OpenAsync();
        await using NpgsqlCommand audit = new(
            "SELECT string_agg(\"Type\", ',' ORDER BY \"Time\") FROM guard.security_events WHERE \"TargetName\" = 'link-robot' AND \"Type\" LIKE 'service-client.%'", connection);
        Assert.Equal("service-client.created,service-client.created,service-client.secret,service-client.secret,service-client.previous-secret-ended,"
            + "service-client.secret,service-client.deleted", await audit.ExecuteScalarAsync());

        // Two made with the same name at once: one is made, the other is a conflict, never a server error (review, 30 Nov).
        async Task<Exception?> MakeAsync()
        {
            using IServiceScope own = _factory.Services.CreateScope();
            try
            {
                await own.ServiceProvider.GetRequiredService<IServiceClients>().CreateAsync(new ServiceClientInput(robot.Id, "acme site race"));
                return null;
            }
            catch (Exception e)
            {
                return e;
            }
        }

        Exception?[] raced = await Task.WhenAll(MakeAsync(), MakeAsync());
        Assert.Single(raced, e => e is null);
        Assert.Equal(GuardErrorCodes.Conflict, Assert.IsType<UserFriendlyException>(raced.Single(e => e is not null)).Code);
        Assert.Single(await clients.ListAsync(robot.Id), c => c.Name == "acme site race");

        // An account that stops being active gets no new secret, as it gets no new client (review, 30 Nov).
        await accounts.DeactivateAsync(robot.Id);
        Assert.Contains("isn't active", (await Assert.ThrowsAsync<UserFriendlyException>(() => clients.NewSecretAsync(hq.Client.Id))).Message);
        await Assert.ThrowsAsync<UserFriendlyException>(() => clients.CreateAsync(new ServiceClientInput(robot.Id, "after")));

        async Task<(SecretMatch, SecretMatch)> MatchAsync(Guid id, string first, string second)
        {
            ServiceClient row = await services.GetRequiredService<GuardDb>().RunAsync(db => db.ServiceClients.AsNoTracking().FirstAsync(c => c.Id == id));
            return (row.Match(PersonalTokens.Hash(first), DateTime.UtcNow), row.Match(PersonalTokens.Hash(second), DateTime.UtcNow));
        }
    }
}
