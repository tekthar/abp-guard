namespace AbpGuard;

/// <summary>
/// What shows a sign-up comes from a person: the answer the visitor sent with the form, checked here. The
/// default asks nothing and lets every sign-up through (the self-service limits still apply), or Guard's proof of work
/// where <c>Guard:ProofOfWork:SignUp</c> is on (0.17.0); a host may ask its own.
/// </summary>
public interface ISignUpChallenges
{
    /// <summary>Whether the answer is right; the address is the visitor's, for providers that check it.</summary>
    Task<bool> VerifyAsync(string? answer, string? address, CancellationToken cancellationToken);

    /// <summary>
    /// A fresh challenge for the sign-up page (0.17.0, <c>GET api/guard/signup/captcha</c>), or null when it asks
    /// nothing or gives its challenge its own way. Guard's own: <see cref="Services.ProofOfWorkSignUpChallenges"/>.
    /// </summary>
    Task<Services.SignUpChallenge?> ChallengeAsync(CancellationToken cancellationToken) => Task.FromResult<Services.SignUpChallenge?>(null);
}

/// <summary>The default: no challenge.</summary>
public sealed class NoSignUpChallenges : ISignUpChallenges
{
    public Task<bool> VerifyAsync(string? answer, string? address, CancellationToken cancellationToken) => Task.FromResult(true);
}
