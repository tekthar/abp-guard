using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Volo.Abp.Security.Claims;
using Volo.Abp.Users;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>ABP's current user is Guard's account (0.17.1): its id from "sub" and its username from "name".</summary>
public sealed partial class GuardAloneTests
{
    [Fact]
    public void Abps_current_user_reads_the_account_guard_names()
    {
        _ = Client(); // the host has started, and Guard's module set where ABP looks
        Guid account = Guid.NewGuid();
        ClaimsPrincipal signedIn = new(new ClaimsIdentity([new Claim("sub", account.ToString()), new Claim("name", "dana")], "Guard", "name", "role"));
        using IServiceScope scope = _factory!.Services.CreateScope();
        using (scope.ServiceProvider.GetRequiredService<ICurrentPrincipalAccessor>().Change(signedIn))
        {
            ICurrentUser user = scope.ServiceProvider.GetRequiredService<ICurrentUser>();
            Assert.Equal((account, "dana", true), (user.Id, user.UserName, user.IsAuthenticated));
        }
    }
}
