using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using AbpGuard.Services;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>
/// Guard's proof of work on sign-up over HTTP (0.17.0): nothing asked until the site turns it on, then a fresh challenge
/// each time, a sign-up only with its answer, and each answer once; signed with a key every server reads alike.
/// </summary>
public sealed partial class GuardAloneTests
{
    [Fact]
    public async Task Sign_up_asks_the_proof_of_work_where_it_is_on_and_each_answer_counts_once()
    {
        // Off by default: no challenge, and a sign-up needs no answer.
        Assert.Equal(HttpStatusCode.NoContent, (await Client().GetAsync("/api/guard/signup/captcha")).StatusCode);

        await using WebApplicationFactory<Program> host = _factory!.WithWebHostBuilder(b => b.ConfigureAppConfiguration((_, c) =>
            c.AddInMemoryCollection(new Dictionary<string, string?> { ["Guard:ProofOfWork:SignUp"] = "true", ["Guard:ProofOfWork:MaxNumber"] = "1000" })));
        HttpClient Make() => host.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true, AllowAutoRedirect = false });

        HttpClient admin = Make();
        string csrf = await SignInAsync(admin, "admin", AdminPassword);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(admin, csrf, HttpMethod.Put, "/api/guard/signup/settings",
            new { enabled = true, directoryId = "00000000-0000-0000-0000-00000000d001", emailDomains = Array.Empty<string>() })).StatusCode);

        HttpClient visitor = Make();
        string data;
        using (JsonDocument challenge = JsonDocument.Parse(await visitor.GetStringAsync("/api/guard/signup/captcha")))
        {
            Assert.Equal("proof-of-work", challenge.RootElement.GetProperty("provider").GetString());
            data = challenge.RootElement.GetProperty("data").GetString()!;
        }

        // No answer, or a wrong one: refused, with what to do.
        HttpResponseMessage unanswered = await visitor.PostAsJsonAsync("/api/guard/signup", new { email = "ola@example.test", displayName = "Ola", password = "Ola-Pass-12345" });
        Assert.False(unanswered.IsSuccessStatusCode);
        Assert.Contains("you're a person", await unanswered.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        string answer = Solve(data);
        Assert.Equal(HttpStatusCode.NoContent, (await visitor.PostAsJsonAsync("/api/guard/signup",
            new { email = "ola@example.test", displayName = "Ola", password = "Ola-Pass-12345", captcha = answer })).StatusCode);

        // The same answer again, for anyone: refused.
        Assert.False((await visitor.PostAsJsonAsync("/api/guard/signup",
            new { email = "piet@example.test", displayName = "Piet", password = "Piet-Pass-12345", captcha = answer })).IsSuccessStatusCode);

        // The key is the site's: another server reading the same database finds the one this server made.
        byte[] made = await host.Services.GetRequiredService<IGuardSiteKeys>().KeyAsync("proof-of-work", default);
        byte[] read = await new GuardSiteKeys(host.Services.GetRequiredService<IServiceScopeFactory>(), host.Services.GetRequiredService<IDataProtectionProvider>())
            .KeyAsync("proof-of-work", default);
        Assert.Equal(32, made.Length);
        Assert.Equal(made, read);
        using JsonDocument signed = JsonDocument.Parse(data);
        Assert.Equal(Convert.ToHexStringLower(HMACSHA256.HashData(read, Encoding.UTF8.GetBytes(signed.RootElement.GetProperty("challenge").GetString()!))),
            signed.RootElement.GetProperty("signature").GetString());
    }

    /// <summary>What the visitor's browser does: finds the number, and sends the challenge back with it (as base64 JSON).</summary>
    private static string Solve(string challenge)
    {
        using JsonDocument c = JsonDocument.Parse(challenge);
        string salt = c.RootElement.GetProperty("salt").GetString()!;
        string hash = c.RootElement.GetProperty("challenge").GetString()!;
        int found = Enumerable.Range(0, c.RootElement.GetProperty("maxnumber").GetInt32() + 1).First(n => ProofOfWork.Hash(salt, n) == hash);
        return Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new
        {
            algorithm = "SHA-256",
            challenge = hash,
            number = found,
            salt,
            signature = c.RootElement.GetProperty("signature").GetString(),
        }));
    }
}
