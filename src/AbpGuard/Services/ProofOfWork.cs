using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Volo.Abp.DependencyInjection;

namespace AbpGuard.Services;

/// <summary>
/// What a sign-up page shows to prove the visitor is a person (0.17.0, <c>GET api/guard/signup/captcha</c>): a question
/// to answer (<see cref="Prompt"/>), or a provider's widget. For a widget the page loads <see cref="ScriptUrl"/> and
/// gives it a container with the CSS class <see cref="Provider"/> names (the one the provider's script renders into,
/// such as "cf-turnstile" or "h-captcha") and <c>data-sitekey</c> set to <see cref="SiteKey"/>; what the widget gives
/// back is the answer sent with the form (<c>captcha</c>). Guard's own proof of work carries its challenge in
/// <see cref="Data"/>, which the visitor's browser solves.
/// </summary>
public sealed record SignUpChallenge(string Provider, string? Prompt = null, string? ScriptUrl = null, string? SiteKey = null, string? Data = null);

/// <summary>
/// A CAPTCHA of Guard's own (0.17.0): a proof of work, with no third party, no account and no tracking. The server hides a
/// number among <see cref="GuardProofOfWorkOptions.MaxNumber"/> and gives its hash with the salt it was hashed with,
/// signed with a site key (<see cref="IGuardSiteKeys"/>); the visitor's browser finds the number (a second or so), and
/// the answer is checked: the signature, the time, the hash, and that it wasn't taken before, on any server (through the
/// site's limits, <see cref="IGuardRateLimits"/>). The challenge's shape is ALTCHA's (MIT), so its widget could read it.
/// </summary>
public sealed class ProofOfWork(IGuardSiteKeys keys, IGuardRateLimits limits, IOptions<GuardOptions> options) : ITransientDependency
{
    private GuardProofOfWorkOptions Options => options.Value.ProofOfWork;

    private TimeSpan Life => TimeSpan.FromMinutes(Math.Clamp(Options.Minutes, 1, 60));

    public async Task<SignUpChallenge> ChallengeAsync(CancellationToken cancellationToken) =>
        new(Options.Provider, Data: Make(await keys.KeyAsync(Options.KeyName, cancellationToken), Options.MaxNumber, DateTimeOffset.UtcNow.Add(Life)));

    /// <summary>Whether the answer (the challenge with the number found, as base64 JSON) is right, and the first time it's given.</summary>
    public async Task<bool> VerifyAsync(string? answer, CancellationToken cancellationToken) =>
        Check(answer, await keys.KeyAsync(Options.KeyName, cancellationToken), DateTimeOffset.UtcNow) is { } solved
        && await limits.TryTakeAsync("proof-of-work|" + solved.Challenge, 1, Life, cancellationToken);

    /// <summary>A challenge (ALTCHA's shape): a number hidden among <paramref name="max"/>, its salt carrying when it expires, signed.</summary>
    public static string Make(byte[] key, int max, DateTimeOffset expires)
    {
        string salt = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12)) + "?expires=" + expires.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        string challenge = Hash(salt, RandomNumberGenerator.GetInt32(0, max + 1));
        return JsonSerializer.Serialize(new
        {
            algorithm = "SHA-256",
            challenge,
            maxnumber = max,
            salt,
            signature = Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(challenge))),
        });
    }

    /// <summary>The challenge an answer solves and when it expires, when the answer is right and signed with the key; else null.</summary>
    public static (string Challenge, DateTimeOffset Expires)? Check(string? answer, byte[] key, DateTimeOffset now)
    {
        if (answer is not { Length: > 0 and < 2048 } || Parse(answer) is not { } a || a.Algorithm != "SHA-256" || a.Number < 0
            || Expires(a.Salt) is not { } expires || expires < now || Hash(a.Salt, a.Number) != a.Challenge)
        {
            return null;
        }

        byte[] given;
        try
        {
            given = Convert.FromHexString(a.Signature);
        }
        catch (FormatException)
        {
            return null;
        }

        return CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(a.Challenge)), given) ? (a.Challenge, expires) : null;
    }

    public static string Hash(string salt, int number) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(salt + number.ToString(CultureInfo.InvariantCulture))));

    private static DateTimeOffset? Expires(string salt) =>
        salt.Split('?', 2) is [_, var query] && query.Split('&').Select(p => p.Split('=', 2)).FirstOrDefault(p => p is ["expires", _]) is [_, var value]
            && long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long at) ? DateTimeOffset.FromUnixTimeSeconds(at) : null;

    private sealed record Answer(string Algorithm, string Challenge, int Number, string Salt, string Signature);

    private static Answer? Parse(string answer)
    {
        try
        {
            return JsonSerializer.Deserialize<Answer>(Convert.FromBase64String(answer), JsonSerializerOptions.Web) is { Algorithm: not null, Challenge: not null, Salt: not null, Signature: not null } a
                ? a : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return null;
        }
    }
}

/// <summary>
/// Sign-up asks Guard's own proof of work (0.17.0), whatever the setting: for a host that registers this as its
/// <see cref="ISignUpChallenges"/>. The sign-up page takes its challenge from <c>GET api/guard/signup/captcha</c>.
/// </summary>
public sealed class ProofOfWorkSignUpChallenges(ProofOfWork proof) : ISignUpChallenges
{
    public Task<bool> VerifyAsync(string? answer, string? address, CancellationToken cancellationToken) => proof.VerifyAsync(answer, cancellationToken);

    public async Task<SignUpChallenge?> ChallengeAsync(CancellationToken cancellationToken) => await proof.ChallengeAsync(cancellationToken);
}

/// <summary>
/// The default (0.17.0): the proof of work while <see cref="GuardProofOfWorkOptions.SignUp"/> is on, read each time so a
/// changed setting counts without a restart; nothing asked while it's off, as <see cref="NoSignUpChallenges"/>.
/// </summary>
internal sealed class GuardSignUpChallenges(IOptionsMonitor<GuardOptions> options, IServiceProvider services) : ISignUpChallenges
{
    private ProofOfWork? Proof => options.CurrentValue.ProofOfWork.SignUp ? services.GetRequiredService<ProofOfWork>() : null;

    public Task<bool> VerifyAsync(string? answer, string? address, CancellationToken cancellationToken) =>
        Proof is { } proof ? proof.VerifyAsync(answer, cancellationToken) : Task.FromResult(true);

    public async Task<SignUpChallenge?> ChallengeAsync(CancellationToken cancellationToken) =>
        Proof is { } proof ? await proof.ChallengeAsync(cancellationToken) : null;
}
