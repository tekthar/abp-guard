using AbpGuard.Domain;
using AbpGuard.Services;

namespace AbpGuard.Tests;

/// <summary>
/// A service client's secrets (0.11.0, docs/service-clients.md): a replaced secret keeps working for its overlap, never
/// more than two work, an overlap of zero ends the old one at once, and ending or unlocking says whether it changed anything.
/// </summary>
public class ServiceClientTests
{
    private static readonly DateTime Now = new(2026, 11, 30, 9, 0, 0, DateTimeKind.Utc);

    private static ServiceClient Client(string secret) =>
        new(Guid.NewGuid(), Guid.NewGuid(), "acme site HQ", "svc_abcdefghijklmnopqrst", Guid.NewGuid(), PersonalTokens.Hash(secret), "gss_aaaaaaaa", TokenAccess.Read,
            null, null, Guid.NewGuid(), Now);

    [Fact]
    public void A_new_secret_works_with_the_previous_one_until_its_overlap_ends()
    {
        ServiceClient client = Client("gss_first");
        Assert.Equal(SecretMatch.Current, client.Match(PersonalTokens.Hash("gss_first"), Now));
        Assert.Equal(SecretMatch.None, client.Match(PersonalTokens.Hash("gss_other"), Now));
        Assert.False(client.HasPreviousSecret(Now));

        client.ReplaceSecret(PersonalTokens.Hash("gss_second"), "gss_bbbbbbbb", TimeSpan.FromDays(1), Now);
        Assert.Equal(SecretMatch.Current, client.Match(PersonalTokens.Hash("gss_second"), Now));
        Assert.Equal(SecretMatch.Previous, client.Match(PersonalTokens.Hash("gss_first"), Now.AddHours(23)));
        Assert.Equal(SecretMatch.None, client.Match(PersonalTokens.Hash("gss_first"), Now.AddDays(1)));
        Assert.Equal(("gss_bbbbbbbb", Now, Now.AddDays(1)), (client.SecretPrefix, client.SecretMadeAt, client.PreviousSecretEndsAt));
    }

    [Fact]
    public void A_second_replacement_ends_the_first_previous_secret_so_never_more_than_two_work()
    {
        ServiceClient client = Client("gss_first");
        client.ReplaceSecret(PersonalTokens.Hash("gss_second"), "gss_bbbbbbbb", TimeSpan.FromDays(1), Now);
        client.ReplaceSecret(PersonalTokens.Hash("gss_third"), "gss_cccccccc", TimeSpan.FromDays(1), Now.AddHours(1));

        Assert.Equal(SecretMatch.Current, client.Match(PersonalTokens.Hash("gss_third"), Now.AddHours(1)));
        Assert.Equal(SecretMatch.Previous, client.Match(PersonalTokens.Hash("gss_second"), Now.AddHours(1)));
        Assert.Equal(SecretMatch.None, client.Match(PersonalTokens.Hash("gss_first"), Now.AddHours(1)));
    }

    [Fact]
    public void An_overlap_of_zero_ends_the_old_secret_at_once_as_when_it_leaked()
    {
        ServiceClient client = Client("gss_first");
        client.ReplaceSecret(PersonalTokens.Hash("gss_second"), "gss_bbbbbbbb", TimeSpan.Zero, Now);

        Assert.Equal(SecretMatch.None, client.Match(PersonalTokens.Hash("gss_first"), Now));
        Assert.Null(client.PreviousSecretHash);
        Assert.Null(client.PreviousSecretEndsAt);
    }

    [Fact]
    public void Ending_the_previous_secret_and_unlocking_say_whether_they_changed_anything()
    {
        ServiceClient client = Client("gss_first");
        Assert.False(client.EndPreviousSecret(Now));

        client.ReplaceSecret(PersonalTokens.Hash("gss_second"), "gss_bbbbbbbb", TimeSpan.FromDays(1), Now);
        Assert.True(client.EndPreviousSecret(Now));
        Assert.Equal(SecretMatch.None, client.Match(PersonalTokens.Hash("gss_first"), Now));
        // Past its overlap, a previous secret is already over: nothing to end.
        client.ReplaceSecret(PersonalTokens.Hash("gss_third"), "gss_cccccccc", TimeSpan.FromHours(1), Now);
        Assert.False(client.EndPreviousSecret(Now.AddHours(2)));

        Assert.False(client.IsLocked(Now));
        Assert.False(client.Unlock(Now));
    }

    [Fact]
    public void A_site_with_service_client_settings_out_of_range_does_not_start()
    {
        Assert.Null(AbpGuardModule.ServiceClientProblem(new GuardServiceClientOptions()));
        Assert.Contains("TokenMinutes is 4", AbpGuardModule.ServiceClientProblem(new GuardServiceClientOptions { TokenMinutes = 4 }));
        Assert.Contains("TokenMinutes is 61", AbpGuardModule.ServiceClientProblem(new GuardServiceClientOptions { TokenMinutes = 61 }));
        Assert.Null(AbpGuardModule.ServiceClientProblem(new GuardServiceClientOptions { TokenMinutes = 60 }));
        Assert.Contains("TokensPerHour", AbpGuardModule.ServiceClientProblem(new GuardServiceClientOptions { TokensPerHour = 0 }));
        Assert.Contains("Overlap", AbpGuardModule.ServiceClientProblem(new GuardServiceClientOptions { Overlap = TimeSpan.FromDays(8) }));
    }
}
