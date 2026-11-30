using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using AbpGuard.Services;
using OpenIddict.Abstractions;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AbpGuard.Host.Tests;

/// <summary>
/// A host's endpoints where a server acts on its own credentials (a new secret, ending its link) check its secret, not a
/// token (IServiceClients.CheckSecretAsync): a leaked token would otherwise mint a secret that outlives it. And an app is
/// deleted safely in the request that read one of its tokens, which another request changed meanwhile.
/// </summary>
public sealed partial class GuardAloneTests
{
    [Fact]
    public async Task A_host_checks_a_clients_own_secret_as_the_token_endpoint_does()
    {
        using IServiceScope scope = _factory!.Services.CreateScope();
        IServiceProvider services = scope.ServiceProvider;
        IServiceAccounts accounts = services.GetRequiredService<IServiceAccounts>();
        IServiceClients clients = services.GetRequiredService<IServiceClients>();
        AccountInfo robot = await accounts.CreateAsync(new ServiceAccountInput("check-robot"));
        NewServiceClientSecret made = await clients.CreateAsync(new ServiceClientInput(robot.Id, "acme site HQ"));
        string id = made.Client.ClientId;

        // The current secret: the client, and not the previous one. A wrong secret, or an ID that's no one's: nothing.
        CheckedServiceClient? current = await clients.CheckSecretAsync(id, made.Secret);
        Assert.Equal((made.Client.Id, false), (current?.Client.Id, current?.PreviousSecret));
        Assert.Null(await clients.CheckSecretAsync(id, "gss_wrong"));
        Assert.Null(await clients.CheckSecretAsync("svc_nobody", made.Secret));
        Assert.Null(await clients.CheckSecretAsync(id, ""));

        // Replaced with an overlap: the old one still passes, marked as the previous one, so a host can refuse it a rotation.
        NewServiceClientSecret second = await clients.NewSecretAsync(made.Client.Id, TimeSpan.FromHours(1));
        Assert.True((await clients.CheckSecretAsync(id, made.Secret))?.PreviousSecret);
        Assert.False((await clients.CheckSecretAsync(id, second.Secret))?.PreviousSecret);

        // Held, or its account deactivated: refused even with the right secret, and back once undone.
        await clients.LockAsync(made.Client.Id, DateTime.UtcNow.AddHours(1));
        Assert.Null(await clients.CheckSecretAsync(id, second.Secret));
        await clients.UnlockAsync(made.Client.Id);
        await accounts.DeactivateAsync(robot.Id);
        Assert.Null(await clients.CheckSecretAsync(id, second.Secret));
        await accounts.ActivateAsync(robot.Id);
        Assert.NotNull(await clients.CheckSecretAsync(id, second.Secret));

        // Switched off: nothing.
        GuardOptions options = services.GetRequiredService<IOptions<GuardOptions>>().Value;
        options.Features.ServiceClients = false;
        try
        {
            Assert.Null(await clients.CheckSecretAsync(id, second.Secret));
        }
        finally
        {
            options.Features.ServiceClients = true;
        }
    }

    [Fact]
    public async Task An_app_deleted_in_the_request_that_read_its_token_goes_with_its_tokens()
    {
        string clientId = "stale-" + Guid.NewGuid().ToString("N")[..8], tokenId;
        using (IServiceScope setup = _factory!.Services.CreateScope())
        {
            IOpenIddictApplicationManager applications = setup.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            IOpenIddictTokenManager made = setup.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>();
            object app = await applications.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                ClientType = ClientTypes.Public,
                DisplayName = "Stale app",
                RedirectUris = { new Uri("http://127.0.0.1/callback") },
            });
            object token = await made.CreateAsync(new OpenIddictTokenDescriptor
            {
                ApplicationId = await applications.GetIdAsync(app),
                Subject = Guid.NewGuid().ToString(),
                Type = TokenTypeHints.AccessToken,
                Status = Statuses.Valid,
                CreationDate = DateTimeOffset.UtcNow,
                ExpirationDate = DateTimeOffset.UtcNow.AddHours(1),
            });
            tokenId = (await made.GetIdAsync(token))!;
        }

        // This request reads the app's token (as validating it does); another request changes it meanwhile.
        using IServiceScope scope = _factory.Services.CreateScope();
        Assert.NotNull(await scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>().FindByIdAsync(tokenId));
        using (IServiceScope other = _factory.Services.CreateScope())
        {
            IOpenIddictTokenManager elsewhere = other.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>();
            Assert.True(await elsewhere.TryRevokeAsync((await elsewhere.FindByIdAsync(tokenId))!));
        }

        // Its stale copy doesn't stop the app going, with its token.
        await scope.ServiceProvider.GetRequiredService<OAuthApps>().DeleteAsync(clientId, default);
        Assert.Null(await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().FindByClientIdAsync(clientId));
        Assert.Equal("0", await SqlAsync($"SELECT count(*) FROM guard.oidc_tokens WHERE \"Id\" = '{tokenId}'"));
    }
}
