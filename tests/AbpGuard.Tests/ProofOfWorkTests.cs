using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using AbpGuard.Services;
using Xunit;

namespace AbpGuard.Tests;

/// <summary>Guard's proof of work (0.17.0): a challenge the browser solves, signed with the site's key, taken once.</summary>
public class ProofOfWorkTests
{
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    [Fact]
    public async Task A_solved_challenge_counts_once_and_only_with_the_sites_key()
    {
        ProofOfWork proof = Proof(Key);
        SignUpChallenge challenge = await proof.ChallengeAsync(default);
        Assert.Equal("proof-of-work", challenge.Provider);
        using (JsonDocument data = JsonDocument.Parse(challenge.Data!))
        {
            Assert.Equal(1_000, data.RootElement.GetProperty("maxnumber").GetInt32());
            Assert.Equal("SHA-256", data.RootElement.GetProperty("algorithm").GetString());
        }

        string answer = Solve(challenge.Data!);
        Assert.True(await proof.VerifyAsync(answer, default));
        Assert.False(await proof.VerifyAsync(answer, default));

        // Another site's key: its answers mean nothing here.
        string elsewhere = Solve((await Proof([.. Key.Reverse()]).ChallengeAsync(default)).Data!);
        Assert.False(await proof.VerifyAsync(elsewhere, default));
    }

    [Fact]
    public void A_wrong_late_or_unsigned_answer_is_refused()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string made = ProofOfWork.Make(Key, 1_000, now.AddMinutes(10));
        string answer = Solve(made);
        Assert.NotNull(ProofOfWork.Check(answer, Key, now));

        Assert.Null(ProofOfWork.Check(answer, Key, now.AddMinutes(11)));
        Assert.Null(ProofOfWork.Check(Solve(made, number => number + 1), Key, now));
        Assert.Null(ProofOfWork.Check(Solve(made, signature: "not hex"), Key, now));
        Assert.Null(ProofOfWork.Check(Solve(made, signature: new string('0', 64)), Key, now));
        Assert.Null(ProofOfWork.Check(Solve(made, algorithm: "SHA-1"), Key, now));
        foreach (string? bad in new[] { null, "", "not base64!", Convert.ToBase64String("{}"u8.ToArray()), Convert.ToBase64String("[1]"u8.ToArray()),
            new string('A', 4096) })
        {
            Assert.Null(ProofOfWork.Check(bad, Key, now));
        }
    }

    [Fact]
    public void How_hard_it_is_stays_within_its_bounds()
    {
        Assert.Equal(1_000, new GuardProofOfWorkOptions { MaxNumber = 5 }.MaxNumber);
        Assert.Equal(10_000_000, new GuardProofOfWorkOptions { MaxNumber = 50_000_000 }.MaxNumber);
        Assert.Equal(100_000, new GuardProofOfWorkOptions().MaxNumber);
        Assert.False(new GuardProofOfWorkOptions().SignUp);
    }

    [Fact]
    public async Task Sign_up_asks_it_only_where_the_setting_is_on()
    {
        ISignUpChallenges off = Challenges(signUp: false);
        Assert.Null(await off.ChallengeAsync(default));
        Assert.True(await off.VerifyAsync(null, "203.0.113.9", default));

        ISignUpChallenges on = Challenges(signUp: true);
        SignUpChallenge challenge = Assert.IsType<SignUpChallenge>(await on.ChallengeAsync(default));
        Assert.False(await on.VerifyAsync(null, "203.0.113.9", default));
        Assert.True(await on.VerifyAsync(Solve(challenge.Data!), "203.0.113.9", default));
    }

    private static ProofOfWork Proof(byte[] key) =>
        new(new FixedKeys(key), new PostgresGuardRateLimits(new ConfigurationBuilder().Build()),
            Options.Create(new GuardOptions { ProofOfWork = new() { MaxNumber = 1_000 } }));

    private static ISignUpChallenges Challenges(bool signUp)
    {
        ServiceCollection services = new();
        services.AddSingleton<IGuardSiteKeys>(new FixedKeys(Key));
        services.AddSingleton<IGuardRateLimits>(new PostgresGuardRateLimits(new ConfigurationBuilder().Build()));
        services.AddTransient<ProofOfWork>();
        services.Configure<GuardOptions>(o => o.ProofOfWork = new() { MaxNumber = 1_000, SignUp = signUp });
        services.AddTransient<ISignUpChallenges, GuardSignUpChallenges>();
        return services.BuildServiceProvider().GetRequiredService<ISignUpChallenges>();
    }

    /// <summary>What the visitor's browser does: finds the number, and sends the challenge back with it (as base64 JSON).</summary>
    internal static string Solve(string challenge, Func<int, int>? number = null, string? signature = null, string? algorithm = null)
    {
        using JsonDocument c = JsonDocument.Parse(challenge);
        string salt = c.RootElement.GetProperty("salt").GetString()!;
        string hash = c.RootElement.GetProperty("challenge").GetString()!;
        int found = Enumerable.Range(0, c.RootElement.GetProperty("maxnumber").GetInt32() + 1).First(n => ProofOfWork.Hash(salt, n) == hash);
        return Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new
        {
            algorithm = algorithm ?? c.RootElement.GetProperty("algorithm").GetString(),
            challenge = hash,
            number = number?.Invoke(found) ?? found,
            salt,
            signature = signature ?? c.RootElement.GetProperty("signature").GetString(),
        }));
    }

    private sealed class FixedKeys(byte[] key) : IGuardSiteKeys
    {
        public Task<byte[]> KeyAsync(string name, CancellationToken cancellationToken) => Task.FromResult(key);
    }
}
