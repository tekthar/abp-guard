using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>
/// Service clients in Guard's administration (0.11.0 step 3, docs/service-clients.md "In Guard's administration"): a site
/// admin lists, makes, gives a new secret, ends the previous one, unlocks and deletes a service account's clients through
/// <c>api/guard/service-accounts/{id}/clients</c>, and the token endpoint follows each change.
/// </summary>
public sealed partial class GuardAloneTests
{
    [Fact]
    public async Task A_site_admin_manages_a_service_accounts_clients_and_the_token_endpoint_follows()
    {
        HttpClient admin = Client();
        string csrf = await SignInAsync(admin, "admin", AdminPassword);
        using IServiceScope scope = _factory!.Services.CreateScope();
        AccountInfo robot = await scope.ServiceProvider.GetRequiredService<IServiceAccounts>().CreateAsync(new ServiceAccountInput("endpoint-robot"));
        AccountInfo other = await scope.ServiceProvider.GetRequiredService<IServiceAccounts>().CreateAsync(new ServiceAccountInput("endpoint-other"));
        string clients = $"/api/guard/service-accounts/{robot.Id}/clients";

        // None yet; a person's account has no clients page.
        using (JsonDocument none = JsonDocument.Parse(await admin.GetStringAsync(clients)))
        {
            Assert.Equal(0, none.RootElement.GetArrayLength());
        }

        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/guard/service-accounts/{Guid.NewGuid()}/clients")).StatusCode);

        // A new client, its secret once; read access unless asked.
        HttpResponseMessage made = await SendAsync(admin, csrf, HttpMethod.Post, clients, new { name = "acme site HQ" });
        Assert.Equal(HttpStatusCode.OK, made.StatusCode);
        Guid id;
        string clientId, secret;
        using (JsonDocument body = JsonDocument.Parse(await made.Content.ReadAsStringAsync()))
        {
            JsonElement client = body.RootElement.GetProperty("client");
            id = client.GetProperty("id").GetGuid();
            clientId = client.GetProperty("clientId").GetString()!;
            secret = body.RootElement.GetProperty("secret").GetString()!;
            Assert.StartsWith("svc_", clientId);
            Assert.StartsWith("gss_", secret);
            Assert.Equal("read", client.GetProperty("access").GetString());
            Assert.Equal(secret[..12], client.GetProperty("secretPrefix").GetString());
        }

        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(clientId, secret)).Status);

        // The list shows it, never a secret.
        string listed = await admin.GetStringAsync(clients);
        Assert.Contains(clientId, listed);
        Assert.DoesNotContain(secret, listed);

        // The same name again, or a bad access, is refused.
        Assert.Equal(HttpStatusCode.Conflict, (await SendAsync(admin, csrf, HttpMethod.Post, clients, new { name = "ACME site hq" })).StatusCode);
        Assert.NotEqual(HttpStatusCode.OK, (await SendAsync(admin, csrf, HttpMethod.Post, clients, new { name = "other", access = "admin" })).StatusCode);

        // Another account's page doesn't reach this client.
        string elsewhere = $"/api/guard/service-accounts/{other.Id}/clients/{id}";
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(admin, csrf, HttpMethod.Delete, elsewhere, new { })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(admin, csrf, HttpMethod.Post, elsewhere + "/secret", new { })).StatusCode);

        // An overlap past 7 days is refused.
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(admin, csrf, HttpMethod.Post, $"{clients}/{id}/secret", new { overlapHours = 169 })).StatusCode);

        // A new secret with an overlap: both work, until the previous one is ended.
        HttpResponseMessage replaced = await SendAsync(admin, csrf, HttpMethod.Post, $"{clients}/{id}/secret", new { overlapHours = 2 });
        Assert.Equal(HttpStatusCode.OK, replaced.StatusCode);
        string second;
        using (JsonDocument body = JsonDocument.Parse(await replaced.Content.ReadAsStringAsync()))
        {
            second = body.RootElement.GetProperty("secret").GetString()!;
            DateTime ends = body.RootElement.GetProperty("client").GetProperty("previousSecretEndsAt").GetDateTime();
            Assert.InRange(ends, DateTime.UtcNow.AddHours(1.9), DateTime.UtcNow.AddHours(2.1));
        }

        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(clientId, secret)).Status);
        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(clientId, second)).Status);
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(admin, csrf, HttpMethod.Delete, $"{clients}/{id}/previous-secret", new { })).StatusCode);
        Assert.NotEqual(HttpStatusCode.OK, (await ClientTokenAsync(clientId, secret)).Status);
        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(clientId, second)).Status);

        // An overlap of zero ends the old secret at once, as when it leaked.
        HttpResponseMessage leaked = await SendAsync(admin, csrf, HttpMethod.Post, $"{clients}/{id}/secret", new { overlapHours = 0 });
        string third = JsonDocument.Parse(await leaked.Content.ReadAsStringAsync()).RootElement.GetProperty("secret").GetString()!;
        Assert.NotEqual(HttpStatusCode.OK, (await ClientTokenAsync(clientId, second)).Status);
        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(clientId, third)).Status);

        // A hold keeps it out, its live token too, until an admin unlocks it.
        string live = (await ClientTokenAsync(clientId, third)).Body.GetProperty("access_token").GetString()!;
        Assert.Equal(HttpStatusCode.OK, (await BearerGetAsync(live, "/api/guard/me")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await SendAsync(admin, csrf, HttpMethod.Post, $"{clients}/{id}/lock", new { until = DateTime.UtcNow.AddDays(400) })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent,
            (await SendAsync(admin, csrf, HttpMethod.Post, $"{clients}/{id}/lock", new { until = DateTime.UtcNow.AddHours(1) })).StatusCode);
        Assert.NotEqual(HttpStatusCode.OK, (await ClientTokenAsync(clientId, third)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await BearerGetAsync(live, "/api/guard/me")).StatusCode);
        Assert.Contains("lockedUntil\":\"", await admin.GetStringAsync(clients));
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(admin, csrf, HttpMethod.Post, $"{clients}/{id}/unlock", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ClientTokenAsync(clientId, third)).Status);

        // A client's own token can't manage clients: it isn't a site admin.
        string access = (await ClientTokenAsync(clientId, third)).Body.GetProperty("access_token").GetString()!;
        Assert.Equal(HttpStatusCode.Forbidden, (await BearerGetAsync(access, clients)).StatusCode);

        // Deleted: gone from the list, and its secret no longer gets a token.
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(admin, csrf, HttpMethod.Delete, $"{clients}/{id}", new { })).StatusCode);
        Assert.DoesNotContain(clientId, await admin.GetStringAsync(clients));
        Assert.NotEqual(HttpStatusCode.OK, (await ClientTokenAsync(clientId, third)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(admin, csrf, HttpMethod.Delete, $"{clients}/{id}", new { })).StatusCode);

        // Each write is in the security log.
        Assert.Equal("service-client.created,service-client.secret,service-client.previous-secret-ended,service-client.secret,service-client.held,service-client.unlocked,service-client.deleted",
            await AuditAsync("endpoint-robot", "service-client.created", "service-client.secret", "service-client.previous-secret-ended", "service-client.held",
                "service-client.unlocked", "service-client.deleted"));

        // Switched off after use: nothing gives access any more (no new client or secret), while what a site made can still
        // be listed, held, unlocked and deleted.
        NewServiceClientSecret kept = await scope.ServiceProvider.GetRequiredService<IServiceClients>().CreateAsync(new ServiceClientInput(robot.Id, "kept"));
        await using WebApplicationFactory<Program> off = _factory.WithWebHostBuilder(host =>
            host.ConfigureAppConfiguration((_, c) => c.AddInMemoryCollection(new Dictionary<string, string?> { ["Guard:Features:ServiceClients"] = "false" })));
        HttpClient offAdmin = off.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true, AllowAutoRedirect = false });
        string offCsrf = await SignInAsync(offAdmin, "admin", AdminPassword);
        Assert.Contains(kept.Client.ClientId, await offAdmin.GetStringAsync(clients));
        Assert.Contains((await SendAsync(offAdmin, offCsrf, HttpMethod.Post, clients, new { name = "refused" })).StatusCode,
            new[] { HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
        Assert.Contains((await SendAsync(offAdmin, offCsrf, HttpMethod.Post, $"{clients}/{kept.Client.Id}/secret", new { })).StatusCode,
            new[] { HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
        Assert.Equal(HttpStatusCode.NoContent,
            (await SendAsync(offAdmin, offCsrf, HttpMethod.Post, $"{clients}/{kept.Client.Id}/lock", new { until = DateTime.UtcNow.AddHours(1) })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(offAdmin, offCsrf, HttpMethod.Post, $"{clients}/{kept.Client.Id}/unlock", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(offAdmin, offCsrf, HttpMethod.Delete, $"{clients}/{kept.Client.Id}", new { })).StatusCode);
    }
}
