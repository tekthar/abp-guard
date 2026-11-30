using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using AbpGuard.Services;
using AbpGuard.Services.Privacy;
using Npgsql;
using OpenIddict.Abstractions;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>
/// Service clients at the token endpoint (0.11.0 step 2, docs/service-clients.md "The grant"), on the sample host's own
/// database: the client credentials grant, the token's claims as the acting context reads them, both secrets through a
/// replacement, the lockout, the rate limit, the switch, an account that stops being active, a deleted client, a merge,
/// and retention.
/// </summary>
public sealed partial class GuardAloneTests
{
    [Fact]
    public async Task A_service_client_gets_a_short_token_limited_as_its_client_is()
    {
        using IServiceScope scope = _factory!.Services.CreateScope();
        IServiceProvider services = scope.ServiceProvider;
        AccountInfo robot = await services.GetRequiredService<IServiceAccounts>().CreateAsync(new ServiceAccountInput("grant-robot"));
        NewServiceClientSecret made = await services.GetRequiredService<IServiceClients>().CreateAsync(new ServiceClientInput(robot.Id, "acme site HQ"));
        Guid resource = Guid.NewGuid();
        await SqlAsync($"UPDATE guard.service_clients SET \"ResourceIds\" = ARRAY['{resource}']::uuid[] WHERE \"Id\" = '{made.Client.Id}'");

        // The site says it takes client credentials, as it's on here.
        using JsonDocument discovery = JsonDocument.Parse(await Client().GetStringAsync("/.well-known/openid-configuration"));
        Assert.Contains("client_credentials", discovery.RootElement.GetProperty("grant_types_supported").EnumerateArray().Select(g => g.GetString()));

        // A token: short, for the API, with no refresh or id token.
        (HttpStatusCode status, JsonElement token) = await ClientTokenAsync(made.Client.ClientId, made.Secret);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.InRange(token.GetProperty("expires_in").GetInt32(), 540, 600);
        Assert.Equal("api", token.GetProperty("scope").GetString());
        Assert.False(token.TryGetProperty("refresh_token", out _));
        Assert.False(token.TryGetProperty("id_token", out _));
        string access = token.GetProperty("access_token").GetString()!;

        // The API sees the service account, limited as the client is: the client's row as the token, read only, one resource.
        using JsonDocument me = JsonDocument.Parse(await (await BearerGetAsync(access, "/api/guard/me")).Content.ReadAsStringAsync());
        JsonElement acting = me.RootElement.GetProperty("acting");
        Assert.Equal(robot.Id, acting.GetProperty("accountId").GetGuid());
        Assert.Equal(made.Client.Id, acting.GetProperty("tokenId").GetGuid());
        Assert.True(acting.GetProperty("readOnly").GetBoolean());
        Assert.Equal([resource], acting.GetProperty("projectIds").EnumerateArray().Select(p => p.GetGuid()));

        // A read-only client is refused a write.
        using HttpRequestMessage write = new(HttpMethod.Put, "/api/guard/me/preferences") { Content = JsonContent.Create(new { }) };
        write.Headers.Authorization = new("Bearer", access);
        HttpResponseMessage written = await Client().SendAsync(write);
        Assert.Equal(HttpStatusCode.Forbidden, written.StatusCode);
        Assert.Contains("read_only", await written.Content.ReadAsStringAsync());

        // HTTP Basic, as OAuth allows, works as well as the form.
        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(made.Client.ClientId, made.Secret, basic: true)).Status);

        // A wrong secret and an ID that's no one's answer alike: invalid_client, saying nothing of which.
        (HttpStatusCode wrongStatus, JsonElement wrong) = await ClientTokenAsync(made.Client.ClientId, made.Secret[..^2] + "xx");
        (HttpStatusCode unknownStatus, JsonElement unknown) = await ClientTokenAsync("svc_aaaaaaaaaaaaaaaaaaaa", made.Secret);
        Assert.NotEqual(HttpStatusCode.OK, wrongStatus);
        Assert.Equal((wrongStatus, "invalid_client"), (unknownStatus, unknown.GetProperty("error").GetString()));
        Assert.Equal(wrong.GetProperty("error_description").GetString(), unknown.GetProperty("error_description").GetString());

        // A new secret: both work through the overlap, the old one audited each time it's used.
        IServiceClients clients = services.GetRequiredService<IServiceClients>();
        NewServiceClientSecret second = await clients.NewSecretAsync(made.Client.Id);
        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(made.Client.ClientId, made.Secret)).Status);
        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(made.Client.ClientId, second.Secret)).Status);
        await clients.EndPreviousSecretAsync(made.Client.Id);
        Assert.Equal("invalid_client", (await ClientTokenAsync(made.Client.ClientId, made.Secret)).Body.GetProperty("error").GetString());

        // Apps switched off don't stop service clients: their tokens aren't an app's.
        GuardFeatures features = services.GetRequiredService<IOptions<GuardOptions>>().Value.Features;
        features.OAuthApps = false;
        try
        {
            Assert.Equal(HttpStatusCode.OK, (await BearerGetAsync(access, "/api/guard/me")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(made.Client.ClientId, second.Secret)).Status);
        }
        finally
        {
            features.OAuthApps = true;
        }

        // In the log: the first token after each secret, and the previous secret's use; routine tokens only stamp the row.
        Assert.Equal("service-client.first-token,service-client.first-token,service-client.previous-secret-used",
            await AuditAsync("grant-robot", "service-client.first-token", "service-client.previous-secret-used"));
        ServiceClientInfo used = (await clients.FindAsync(made.Client.ClientId))!;
        Assert.InRange(used.LastUsedAt!.Value, DateTime.UtcNow.AddMinutes(-2), DateTime.UtcNow.AddMinutes(1));
    }

    [Fact]
    public async Task A_service_client_is_locked_limited_switched_off_and_stopped_with_its_account()
    {
        using IServiceScope scope = _factory!.Services.CreateScope();
        IServiceProvider services = scope.ServiceProvider;
        IServiceAccounts accounts = services.GetRequiredService<IServiceAccounts>();
        IServiceClients clients = services.GetRequiredService<IServiceClients>();
        GuardOptions options = services.GetRequiredService<IOptions<GuardOptions>>().Value;
        AccountInfo robot = await accounts.CreateAsync(new ServiceAccountInput("limit-robot"));
        NewServiceClientSecret made = await clients.CreateAsync(new ServiceClientInput(robot.Id, "acme site HQ") { Access = "write" });

        // Wrong secrets lock only the address they came from (review, 30 Nov): the client ID isn't secret, so a client-wide lock
        // would let anyone keep the real server out. Address A is locked, even with the right secret; B, with it, is served.
        await using (WebApplicationFactory<Program> addressed = _factory.WithWebHostBuilder(host =>
            host.ConfigureServices(s => s.AddTransient<IStartupFilter, GrantAddresses>())))
        {
            addressed.Services.GetRequiredService<IOptions<GuardOptions>>().Value.ServiceClients.Lockout.Attempts = 3;
            HttpClient fromA = Addressed(addressed, "203.0.113.7");
            HttpClient fromB = Addressed(addressed, "198.51.100.9");
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal("invalid_client", (await ClientTokenAsync(made.Client.ClientId, "gss_wrong" + i, via: fromA)).Body.GetProperty("error").GetString());
            }

            Assert.Equal("invalid_client", (await ClientTokenAsync(made.Client.ClientId, made.Secret, via: fromA)).Body.GetProperty("error").GetString());
            Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(made.Client.ClientId, made.Secret, via: fromB)).Status);
            Assert.Null((await clients.FindAsync(made.Client.ClientId))!.LockedUntil);
            Assert.Contains("203.0.113.7", await SqlAsync(
                "SELECT \"Detail\" FROM guard.security_events WHERE \"Type\" = 'service-client.locked' AND \"TargetName\" = 'limit-robot'"));

            // An admin's unlock lets the locked address back in (the real server, say, that tried a secret replaced with no
            // overlap), and the audit names it. Unlocking again, with nothing locked, writes nothing.
            await clients.UnlockAsync(made.Client.Id);
            Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(made.Client.ClientId, made.Secret, via: fromA)).Status);
            Assert.Contains("203.0.113.7", await SqlAsync(
                "SELECT \"Detail\" FROM guard.security_events WHERE \"Type\" = 'service-client.unlocked' AND \"TargetName\" = 'limit-robot'"));
            await clients.UnlockAsync(made.Client.Id);
            Assert.Equal("1", await SqlAsync("SELECT count(*) FROM guard.security_events WHERE \"Type\" = 'service-client.unlocked' AND \"TargetName\" = 'limit-robot'"));
        }

        // A hold, a deliberate lock (an admin's or the host's), keeps every address out until it's unlocked; it must end in
        // the future, within a year.
        await Assert.ThrowsAsync<Volo.Abp.UserFriendlyException>(() => clients.LockAsync(made.Client.Id, DateTime.UtcNow.AddMinutes(-1)));
        await Assert.ThrowsAsync<Volo.Abp.UserFriendlyException>(() => clients.LockAsync(made.Client.Id, DateTime.UtcNow.AddDays(366)));
        await clients.LockAsync(made.Client.Id, DateTime.UtcNow.AddHours(1));
        Assert.NotNull((await clients.FindAsync(made.Client.ClientId))!.LockedUntil);
        Assert.Equal("invalid_client", (await ClientTokenAsync(made.Client.ClientId, made.Secret)).Body.GetProperty("error").GetString());
        Assert.Equal("1", await SqlAsync("SELECT count(*) FROM guard.security_events WHERE \"Type\" = 'service-client.held' AND \"TargetName\" = 'limit-robot'"));
        await clients.UnlockAsync(made.Client.Id);
        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(made.Client.ClientId, made.Secret)).Status);

        // The rate limit counts the client's tokens of the last hour, on every server: past it, refused, and audited once.
        options.ServiceClients.TokensPerHour = 4;
        try
        {
            Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(made.Client.ClientId, made.Secret)).Status);
            (_, JsonElement limited) = await ClientTokenAsync(made.Client.ClientId, made.Secret);
            Assert.Equal("invalid_client", limited.GetProperty("error").GetString());
            Assert.Contains("last hour", limited.GetProperty("error_description").GetString());
            await ClientTokenAsync(made.Client.ClientId, made.Secret);
        }
        finally
        {
            options.ServiceClients.TokensPerHour = 60;
        }

        Assert.Equal("service-client.locked,service-client.unlocked,service-client.unlocked,service-client.rate-limited",
            await AuditAsync("limit-robot", "service-client.locked", "service-client.unlocked", "service-client.rate-limited"));

        // Switched off: no token, and one given before stops at the next request.
        string access = (await ClientTokenAsync(made.Client.ClientId, made.Secret)).Body.GetProperty("access_token").GetString()!;
        Assert.Equal(HttpStatusCode.OK, (await BearerGetAsync(access, "/api/guard/me")).StatusCode);
        options.Features.ServiceClients = false;
        try
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await BearerGetAsync(access, "/api/guard/me")).StatusCode);
            Assert.Equal("invalid_client", (await ClientTokenAsync(made.Client.ClientId, made.Secret)).Body.GetProperty("error").GetString());
        }
        finally
        {
            options.Features.ServiceClients = true;
        }

        // Its account deactivated: its token stops at once (revoked with the account's sessions), and no new one is given.
        // Activated again, the client works again: it was kept.
        Assert.Equal(HttpStatusCode.OK, (await BearerGetAsync(access, "/api/guard/me")).StatusCode);
        await accounts.DeactivateAsync(robot.Id);
        Assert.Equal(HttpStatusCode.Unauthorized, (await BearerGetAsync(access, "/api/guard/me")).StatusCode);
        (_, JsonElement inactive) = await ClientTokenAsync(made.Client.ClientId, made.Secret);
        Assert.Equal(("invalid_client", "The client's account isn't active."),
            (inactive.GetProperty("error").GetString(), inactive.GetProperty("error_description").GetString()));
        await accounts.ActivateAsync(robot.Id);
        access = (await ClientTokenAsync(made.Client.ClientId, made.Secret)).Body.GetProperty("access_token").GetString()!;
        Assert.Equal(HttpStatusCode.OK, (await BearerGetAsync(access, "/api/guard/me")).StatusCode);

        // Deleted: its token stops, and its ID gets nothing more.
        await clients.DeleteAsync(made.Client.Id);
        Assert.Equal(HttpStatusCode.Unauthorized, (await BearerGetAsync(access, "/api/guard/me")).StatusCode);
        Assert.Equal("invalid_client", (await ClientTokenAsync(made.Client.ClientId, made.Secret)).Body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_merge_deletes_the_merged_accounts_clients_and_retention_prunes_their_tokens()
    {
        using IServiceScope scope = _factory!.Services.CreateScope();
        IServiceProvider services = scope.ServiceProvider;
        IServiceAccounts accounts = services.GetRequiredService<IServiceAccounts>();
        IServiceClients clients = services.GetRequiredService<IServiceClients>();
        IOpenIddictApplicationManager applications = services.GetRequiredService<IOpenIddictApplicationManager>();
        AccountInfo kept = await accounts.CreateAsync(new ServiceAccountInput("kept-robot"));
        AccountInfo merged = await accounts.CreateAsync(new ServiceAccountInput("merged-robot"));
        NewServiceClientSecret keptClient = await clients.CreateAsync(new ServiceClientInput(kept.Id, "acme site HQ"));
        NewServiceClientSecret mergedClient = await clients.CreateAsync(new ServiceClientInput(merged.Id, "acme site DR"));
        string mergedToken = (await ClientTokenAsync(mergedClient.Client.ClientId, mergedClient.Secret)).Body.GetProperty("access_token").GetString()!;
        Assert.Equal(HttpStatusCode.OK, (await BearerGetAsync(mergedToken, "/api/guard/me")).StatusCode);

        // Merged: its client goes with its application and tokens, audited; the survivor's stays; no credential moves over.
        AccountInfo admin = (await services.GetRequiredService<IAccountLookup>().FindByUsernameAsync("admin"))!;
        await services.GetRequiredService<AccountMergeService>().MergeAsync(merged.Id, kept.Id, admin.Id, "test", "merged-robot", default);
        Assert.Null(await clients.FindAsync(mergedClient.Client.ClientId));
        using (IServiceScope after = _factory.Services.CreateScope())
        {
            // As the next request sees it: this scope's OpenIddict still holds the application it read before the merge.
            Assert.Null(await after.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().FindByClientIdAsync(mergedClient.Client.ClientId));
        }

        Assert.Equal(HttpStatusCode.Unauthorized, (await BearerGetAsync(mergedToken, "/api/guard/me")).StatusCode);
        Assert.Equal("invalid_client", (await ClientTokenAsync(mergedClient.Client.ClientId, mergedClient.Secret)).Body.GetProperty("error").GetString());
        Assert.Equal(["acme site HQ"], (await clients.ListAsync(kept.Id)).Select(c => c.Name));
        Assert.Equal("service-client.deleted", await AuditAsync("merged-robot", "service-client.deleted"));

        // Retention: a client's token a day past its expiry goes, a fresh one stays; an application a service client's row
        // never got goes once it's an hour old, a new one stays (its row may be on its way).
        await ClientTokenAsync(keptClient.Client.ClientId, keptClient.Secret);
        await ClientTokenAsync(keptClient.Client.ClientId, keptClient.Secret);
        string keptApp = (await applications.GetIdAsync((await applications.FindByClientIdAsync(keptClient.Client.ClientId))!))!;
        await SqlAsync($"""
            UPDATE guard.oidc_tokens SET "ExpirationDate" = now() - interval '2 days'
            WHERE "Id" = (SELECT "Id" FROM guard.oidc_tokens WHERE "ApplicationId" = '{keptApp}' ORDER BY "CreationDate" LIMIT 1)
            """);
        await applications.CreateAsync(Orphan("svc_orphanoldaaaaaaaaaaa", DateTime.UtcNow.AddHours(-2)));
        await applications.CreateAsync(Orphan("svc_orphannewaaaaaaaaaaa", DateTime.UtcNow));
        await services.GetServices<IPersonalDataSweeper>().OfType<GuardRetention>().Single().SweepAsync(GuardRetention.AppSignIns, DateTime.UtcNow.AddDays(-30), 1000);
        Assert.Equal("1", await SqlAsync($"SELECT count(*) FROM guard.oidc_tokens WHERE \"ApplicationId\" = '{keptApp}'"));
        Assert.Null(await applications.FindByClientIdAsync("svc_orphanoldaaaaaaaaaaa"));
        Assert.NotNull(await applications.FindByClientIdAsync("svc_orphannewaaaaaaaaaaa"));
        Assert.NotNull(await applications.FindByClientIdAsync(keptClient.Client.ClientId));

        OpenIddictApplicationDescriptor Orphan(string clientId, DateTime madeAt) => new()
        {
            ClientId = clientId,
            ClientSecret = "orphan-" + Guid.NewGuid(),
            ClientType = OpenIddictConstants.ClientTypes.Confidential,
            Properties =
            {
                [services.GetRequiredService<IOptions<GuardNames>>().Value.AppKindProperty] = JsonSerializer.SerializeToElement(OAuthAgents.ServiceClient),
                [ServiceClientManager.MadeAtProperty] = JsonSerializer.SerializeToElement(madeAt),
            },
        };
    }

    /// <summary>The client credentials grant, with the secret in the form or in HTTP Basic: the status and the answer.</summary>
    private async Task<(HttpStatusCode Status, JsonElement Body)> ClientTokenAsync(string clientId, string secret, bool basic = false, HttpClient? via = null)
    {
        Dictionary<string, string> form = new() { ["grant_type"] = "client_credentials" };
        using HttpRequestMessage request = new(HttpMethod.Post, "/connect/token");
        if (basic)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(clientId)}:{Uri.EscapeDataString(secret)}")));
        }
        else
        {
            form["client_id"] = clientId;
            form["client_secret"] = secret;
        }

        request.Content = new FormUrlEncodedContent(form);
        HttpResponseMessage response = await (via ?? Client()).SendAsync(request);
        string body = await response.Content.ReadAsStringAsync();
        return (response.StatusCode, JsonDocument.Parse(body).RootElement.Clone());
    }

    private const string TestIpHeader = "X-Test-Client-Ip";

    private static HttpClient Addressed(WebApplicationFactory<Program> factory, string ip)
    {
        HttpClient client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false, AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Add(TestIpHeader, ip);
        return client;
    }

    /// <summary>Gives each request the client address its test header names, ahead of the host's own middleware.</summary>
    private sealed class GrantAddresses : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, rest) =>
            {
                if (context.Request.Headers.TryGetValue(TestIpHeader, out Microsoft.Extensions.Primitives.StringValues ip))
                {
                    context.Connection.RemoteIpAddress = IPAddress.Parse(ip.ToString());
                }

                return rest(context);
            });
            next(app);
        };
    }

    private async Task<HttpResponseMessage> BearerGetAsync(string token, string url)
    {
        using HttpRequestMessage request = new(HttpMethod.Get, url);
        request.Headers.Authorization = new("Bearer", token);
        return await Client().SendAsync(request);
    }

    /// <summary>The audit types of these kinds against the account, oldest first.</summary>
    private Task<string> AuditAsync(string account, params string[] types) =>
        SqlAsync($"SELECT coalesce(string_agg(\"Type\", ',' ORDER BY \"Time\"), '') FROM guard.security_events WHERE \"TargetName\" = '{account}' "
            + $"AND \"Type\" IN ({string.Join(',', types.Select(t => $"'{t}'"))})");

    /// <summary>Runs SQL on the host's database; the first value, as text.</summary>
    private async Task<string> SqlAsync(string sql)
    {
        await using NpgsqlConnection connection = new($"{Server};Database={_database}");
        await connection.OpenAsync();
        await using NpgsqlCommand command = new(sql, connection);
        return (await command.ExecuteScalarAsync())?.ToString() ?? "";
    }
}
