using System.Net;
using System.Text.Json;
using Npgsql;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>
/// What a person does from their own account page in 0.10.0: mail an address's link again, regenerate a token, take back
/// an erasure request, and see when an app they allowed last worked for them. Each shows what's refused as well.
/// </summary>
public sealed partial class SecurityTests
{
    [Fact]
    public async Task A_person_has_an_address_link_mailed_again_only_while_it_waits()
    {
        Session admin = await SignInAsync("admin", AdminPassword);
        await CreateAccountAsync(admin, "rhea", "rhea@example.test");
        Session rhea = await SignInAsync("rhea", Password);

        (HttpStatusCode code, string body) = await rhea.SendAsync(HttpMethod.Post, "/api/guard/me/emails", new { email = "rhea@home.example" });
        Assert.True(code == HttpStatusCode.OK, body);
        Guid waiting = AddressId(body, "rhea@home.example");
        string first = TokenIn(await LastMailToAsync("rhea@home.example"));

        // Again: a second link, and either one confirms it.
        (code, body) = await rhea.SendAsync(HttpMethod.Post, $"/api/guard/me/emails/{waiting}/resend");
        Assert.True(code == HttpStatusCode.OK, body);
        string second = TokenIn(await LastMailToAsync("rhea@home.example"));
        Assert.NotEqual(first, second);
        Assert.Equal(2, Directory.GetFiles(_mail, "*.eml").Count(f => File.ReadAllText(f).Contains("<rhea@home.example>", StringComparison.Ordinal)));

        // Someone else's address is not theirs to mail.
        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Post, $"/api/guard/me/emails/{waiting}/resend")).Code);

        Assert.Equal(HttpStatusCode.OK, (await rhea.SendAsync(HttpMethod.Post, "/api/guard/emails/verify", new { token = second })).Code);
        (code, body) = await rhea.SendAsync(HttpMethod.Post, $"/api/guard/me/emails/{waiting}/resend");
        Assert.Equal(HttpStatusCode.BadRequest, code);
        Assert.Contains("confirmed already", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Regenerating_a_token_keeps_its_settings_and_ends_the_old_secret()
    {
        Session admin = await SignInAsync("admin", AdminPassword);
        await CreateAccountAsync(admin, "theo", "theo@example.test");
        Session theo = await SignInAsync("theo", Password);
        (HttpStatusCode code, string body) = await theo.SendAsync(HttpMethod.Post, "/api/guard/me/tokens", new { name = "deploy script", access = "read", days = 30 });
        Assert.True(code == HttpStatusCode.OK, body);
        JsonElement made = JsonDocument.Parse(body).RootElement;
        Guid old = made.GetProperty("token").GetProperty("id").GetGuid();
        string oldSecret = made.GetProperty("secret").GetString()!;
        Assert.Equal(HttpStatusCode.OK, (await BearerAsync(oldSecret, "/api/guard/me")).StatusCode);

        // No days: as long as the old one lived.
        (code, body) = await theo.SendAsync(HttpMethod.Post, $"/api/guard/me/tokens/{old}/regenerate");
        Assert.True(code == HttpStatusCode.OK, body);
        JsonElement regenerated = JsonDocument.Parse(body).RootElement;
        JsonElement token = regenerated.GetProperty("token");
        string newSecret = regenerated.GetProperty("secret").GetString()!;
        Assert.NotEqual(old, token.GetProperty("id").GetGuid());
        Assert.Equal("deploy script", token.GetProperty("name").GetString());
        Assert.Equal("read", token.GetProperty("access").GetString());
        Assert.InRange((token.GetProperty("expiresAt").GetDateTime() - DateTime.UtcNow).TotalDays, 29.9, 30.1);
        Assert.Equal(HttpStatusCode.Unauthorized, (await BearerAsync(oldSecret, "/api/guard/me")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await BearerAsync(newSecret, "/api/guard/me")).StatusCode);

        // The old one shows revoked, and can't be regenerated again; days, given, is the new one's life.
        using (JsonDocument mine = JsonDocument.Parse((await theo.SendAsync(HttpMethod.Get, "/api/guard/me/tokens")).Body))
        {
            JsonElement before = mine.RootElement.EnumerateArray().Single(t => t.GetProperty("id").GetGuid() == old);
            Assert.False(before.GetProperty("active").GetBoolean());
        }

        (code, body) = await theo.SendAsync(HttpMethod.Post, $"/api/guard/me/tokens/{old}/regenerate");
        Assert.Equal(HttpStatusCode.BadRequest, code);
        Assert.Equal("token_revoked", ErrorCode(body));
        (code, body) = await theo.SendAsync(HttpMethod.Post, $"/api/guard/me/tokens/{token.GetProperty("id").GetGuid()}/regenerate", new { days = 7 });
        Assert.True(code == HttpStatusCode.OK, body);
        Assert.InRange((JsonDocument.Parse(body).RootElement.GetProperty("token").GetProperty("expiresAt").GetDateTime() - DateTime.UtcNow).TotalDays, 6.9, 7.1);

        // A token can't regenerate itself (it never passes a step-up), nor can anyone regenerate another's.
        using (HttpRequestMessage bearer = Post($"/api/guard/me/tokens/{old}/regenerate", null, null))
        {
            bearer.Headers.Authorization = new("Bearer", newSecret);
            Assert.NotEqual(HttpStatusCode.OK, (await Client().SendAsync(bearer)).StatusCode);
        }

        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Post, $"/api/guard/me/tokens/{token.GetProperty("id").GetGuid()}/regenerate")).Code);
        Assert.Equal(2L, await CountEventsAsync("token.regenerated"));
    }

    [Fact]
    public async Task A_person_takes_back_a_waiting_erasure_request_and_may_ask_again()
    {
        Session admin = await SignInAsync("admin", AdminPassword);
        await CreateAccountAsync(admin, "una", "una@example.test");
        Session una = await SignInAsync("una", Password);
        Assert.Equal(HttpStatusCode.OK, (await una.SendAsync(HttpMethod.Post, "/api/guard/me/erasure-request", new { reason = "Leaving" })).Code);

        Assert.Equal(HttpStatusCode.NoContent, (await una.SendAsync(HttpMethod.Delete, "/api/guard/me/erasure-request")).Code);
        Assert.Equal("withdrawn", JsonDocument.Parse((await una.SendAsync(HttpMethod.Get, "/api/guard/me/erasure-request")).Body).RootElement.GetProperty("state").GetString());
        // Nothing waits now: the same answer, and nothing more in the log.
        Assert.Equal(HttpStatusCode.NoContent, (await una.SendAsync(HttpMethod.Delete, "/api/guard/me/erasure-request")).Code);
        Assert.Equal(1L, await CountEventsAsync("privacy.erasure.withdrawn"));

        // An admin's list shows it taken back, so no one erases it; asking again opens a new one.
        Assert.Contains(JsonDocument.Parse((await admin.SendAsync(HttpMethod.Get, "/api/guard/privacy/erasures")).Body).RootElement.EnumerateArray(),
            e => e.GetProperty("about").GetString() == "una" && e.GetProperty("state").GetString() == "withdrawn");
        Assert.Equal(HttpStatusCode.OK, (await una.SendAsync(HttpMethod.Post, "/api/guard/me/erasure-request", new { reason = "Leaving after all" })).Code);
        Assert.Equal("requested", JsonDocument.Parse((await una.SendAsync(HttpMethod.Get, "/api/guard/me/erasure-request")).Body).RootElement.GetProperty("state").GetString());
    }

    [Fact]
    public async Task An_app_a_person_allowed_shows_when_it_last_got_a_token()
    {
        Session admin = await SignInAsync("admin", AdminPassword);
        string clientId = await RegisterAppAsync();
        DateTime before = DateTime.UtcNow.AddSeconds(-5);
        await AppTokensAsync(admin, clientId, "api offline_access");

        JsonElement grant = JsonDocument.Parse((await admin.SendAsync(HttpMethod.Get, "/api/guard/me/apps")).Body).RootElement.EnumerateArray()
            .Single(g => g.GetProperty("clientId").GetString() == clientId);
        Assert.Equal(JsonValueKind.String, grant.GetProperty("lastUsedAt").ValueKind);
        DateTime used = grant.GetProperty("lastUsedAt").GetDateTime().ToUniversalTime();
        Assert.True(used >= before && used >= grant.GetProperty("grantedAt").GetDateTime().ToUniversalTime().AddSeconds(-1), $"{used:o}");
    }

    private static Guid AddressId(string body, string email) =>
        JsonDocument.Parse(body).RootElement.GetProperty("addresses").EnumerateArray().Single(a => a.GetProperty("email").GetString() == email).GetProperty("id").GetGuid();

    private static string? ErrorCode(string body) => JsonDocument.Parse(body).RootElement.GetProperty("error").GetProperty("code").GetString();

    private static HttpRequestMessage Post(string url, string? csrf, object? body)
    {
        HttpRequestMessage request = new(HttpMethod.Post, url) { Content = body is null ? null : System.Net.Http.Json.JsonContent.Create(body) };
        if (csrf is not null)
        {
            request.Headers.Add(CsrfHeader, csrf);
        }

        return request;
    }

    private async Task<long> CountEventsAsync(string type)
    {
        await using NpgsqlConnection connection = new($"{Server};Database={_database}");
        await connection.OpenAsync();
        await using NpgsqlCommand count = new("SELECT count(*) FROM guard.security_events WHERE \"Type\" = @type", connection);
        count.Parameters.AddWithValue("type", type);
        return (long)(await count.ExecuteScalarAsync())!;
    }
}
