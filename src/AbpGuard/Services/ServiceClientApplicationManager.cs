using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Core;
using OpenIddict.EntityFrameworkCore.Models;

namespace AbpGuard.Services;

/// <summary>
/// OpenIddict's application manager, with a service client's secret checked against Guard's table (its current and
/// previous secrets, the lockout) instead of the application's single <c>ClientSecret</c>, which for these is a random
/// value nobody has. Every other application is checked as OpenIddict checks it. The check is the manager's because
/// OpenIddict 7 runs its own secret check whatever a handler before it decided (docs/service-clients.md).
/// </summary>
public class ServiceClientApplicationManager(
    IOpenIddictApplicationCache<OpenIddictEntityFrameworkCoreApplication<Guid>> cache,
    ILogger<OpenIddictApplicationManager<OpenIddictEntityFrameworkCoreApplication<Guid>>> logger,
    IOptionsMonitor<OpenIddictCoreOptions> options,
    IOpenIddictApplicationStore<OpenIddictEntityFrameworkCoreApplication<Guid>> store,
    IServiceProvider services)
    : OpenIddictApplicationManager<OpenIddictEntityFrameworkCoreApplication<Guid>>(cache, logger, options, store)
{
    public override async ValueTask<bool> ValidateClientSecretAsync(OpenIddictEntityFrameworkCoreApplication<Guid> application, string secret,
        CancellationToken cancellationToken = default)
    {
        if (!await IsServiceClientAsync(application, cancellationToken))
        {
            return await base.ValidateClientSecretAsync(application, secret, cancellationToken);
        }

        // Resolved here, not taken in the constructor: the grant is the request's, and Guard's services use this manager.
        return await services.GetRequiredService<ServiceClientGrant>().CheckSecretAsync(application.Id.ToString(), secret, cancellationToken);
    }

    /// <summary>Whether the application is a service client's: its kind, in its properties.</summary>
    public async ValueTask<bool> IsServiceClientAsync(OpenIddictEntityFrameworkCoreApplication<Guid> application, CancellationToken cancellationToken = default) =>
        (await GetPropertiesAsync(application, cancellationToken)).TryGetValue(services.GetRequiredService<IOptions<GuardNames>>().Value.AppKindProperty, out JsonElement kind)
        && kind.ValueKind == JsonValueKind.String && kind.GetString() == OAuthAgents.ServiceClient;
}
