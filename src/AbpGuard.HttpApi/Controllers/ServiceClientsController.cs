using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using AbpGuard.Acting;
using AbpGuard.Domain;
using AbpGuard.Services;
using Volo.Abp;
using Volo.Abp.Domain.Entities;

namespace AbpGuard.Controllers;

/// <summary>
/// A service client to make: its name, unique within the account ignoring case (1 to 100 characters), and a personal
/// token's limits: <c>read</c> (the default) or <c>write</c>, the resources it's limited to and the tools (none for all).
/// </summary>
public sealed record CreateServiceClientInput(string Name, string? Access = null, List<Guid>? ResourceIds = null, List<string>? Tools = null);

/// <summary>
/// How many hours the current secret keeps working beside the new one, from 0 (it stops at once, as when it leaked) to
/// 168; none for the site's overlap (<c>Guard:ServiceClients:Overlap</c>, a day by default).
/// </summary>
public sealed record NewServiceClientSecretInput(int? OverlapHours = null);

/// <summary>When a deliberate lock ends: in the future, at most a year away.</summary>
public sealed record LockServiceClientInput(DateTime Until);

/// <summary>
/// A service account's clients, for site admins (docs/service-clients.md): servers that take short access tokens as the
/// account with OAuth's client credentials. Only what gives access needs <c>Guard:Features:ServiceClients</c> on (making a
/// client or a secret), so a site that turns it off can still list, hold, unlock and delete what it made. Only what
/// gives access takes the step-up that making the account's tokens does (<c>service-accounts</c>): making a client, a
/// new secret, unlocking. Holding one, ending a previous secret and deleting are the safe direction, which stopping a
/// leak never waits on. A client is named by Guard's id, the <see cref="ServiceClientInfo.Id"/>, never its <c>svc_</c>
/// client ID; one that isn't the account's answers 404, as one that doesn't exist does.
/// </summary>
[Route("api/guard/service-accounts/{id:guid}/clients")]
[Authorize(Policy = GuardPolicies.Admin)]
public class ServiceClientsController(GuardDb guardDb, IServiceClients clients) : GuardControllerBase
{
    /// <summary>The account's clients, by name: never a secret, only its prefix.</summary>
    [HttpGet]
    public async Task<IReadOnlyList<ServiceClientInfo>> List(Guid id, CancellationToken cancellationToken)
    {
        await ServiceAccountAsync(id, cancellationToken);
        return await clients.ListAsync(id, cancellationToken);
    }

    /// <summary>A new client, with its secret: the only time the secret is shown.</summary>
    [HttpPost]
    [GuardFeature(nameof(GuardFeatures.ServiceClients))]
    [StepUp(StepUpCategories.ServiceAccounts)]
    public async Task<NewServiceClientSecret> Create(Guid id, [FromBody] CreateServiceClientInput input, CancellationToken cancellationToken)
    {
        await ServiceAccountAsync(id, cancellationToken);
        return await clients.CreateAsync(new ServiceClientInput(id, input.Name ?? "")
        {
            Access = string.IsNullOrWhiteSpace(input.Access) ? TokenAccess.Read : input.Access,
            ResourceIds = input.ResourceIds,
            Tools = input.Tools,
        }, cancellationToken);
    }

    /// <summary>
    /// A new secret, shown once. The current one keeps working for the overlap; one still in an earlier overlap stops now,
    /// so never more than two work.
    /// </summary>
    [HttpPost("{clientId:guid}/secret")]
    [GuardFeature(nameof(GuardFeatures.ServiceClients))]
    [StepUp(StepUpCategories.ServiceAccounts)]
    public async Task<NewServiceClientSecret> NewSecret(Guid id, Guid clientId, [FromBody] NewServiceClientSecretInput? input, CancellationToken cancellationToken)
    {
        if (input?.OverlapHours is < 0 or > 168)
        {
            throw new UserFriendlyException("The previous secret keeps working for 0 to 168 hours (7 days).");
        }

        await ClientAsync(id, clientId, cancellationToken);
        return await clients.NewSecretAsync(clientId, input?.OverlapHours is { } hours ? TimeSpan.FromHours(hours) : null, cancellationToken);
    }

    /// <summary>Ends the previous secret now, for a holder that has switched over early. Nothing happens when there's none.</summary>
    [HttpDelete("{clientId:guid}/previous-secret")]
    public async Task<NoContentResult> EndPreviousSecret(Guid id, Guid clientId, CancellationToken cancellationToken)
    {
        await ClientAsync(id, clientId, cancellationToken);
        await clients.EndPreviousSecretAsync(clientId, cancellationToken);
        return NoContent();
    }

    /// <summary>
    /// Holds the client until then: no address gets a token, and its live tokens stop at once. For a runaway or suspect
    /// integration while someone looks into it; unlike deleting, it's undone by unlocking, with nothing to change on the
    /// other side. Holding again replaces the time.
    /// </summary>
    [HttpPost("{clientId:guid}/lock")]
    public async Task<NoContentResult> Lock(Guid id, Guid clientId, [FromBody] LockServiceClientInput input, CancellationToken cancellationToken)
    {
        await ClientAsync(id, clientId, cancellationToken);
        await clients.LockAsync(clientId, input.Until, cancellationToken);
        return NoContent();
    }

    /// <summary>
    /// Unlocks the client: ends a hold, and lets back in the addresses wrong secrets locked out of it (the real server,
    /// say, that tried a secret replaced with no overlap). It gives access back, so it takes the step-up.
    /// </summary>
    [HttpPost("{clientId:guid}/unlock")]
    [StepUp(StepUpCategories.ServiceAccounts)]
    public async Task<NoContentResult> Unlock(Guid id, Guid clientId, CancellationToken cancellationToken)
    {
        await ClientAsync(id, clientId, cancellationToken);
        await clients.UnlockAsync(clientId, cancellationToken);
        return NoContent();
    }

    /// <summary>Deletes the client: its tokens stop at once, and the servers holding it get no new one.</summary>
    [HttpDelete("{clientId:guid}")]
    public async Task<NoContentResult> Delete(Guid id, Guid clientId, CancellationToken cancellationToken)
    {
        await ClientAsync(id, clientId, cancellationToken);
        await clients.DeleteAsync(clientId, cancellationToken);
        return NoContent();
    }

    /// <summary>A service account that may have clients: not a person's, not an agent's. Else 404.</summary>
    private Task ServiceAccountAsync(Guid id, CancellationToken cancellationToken) => guardDb.RunAsync(async db =>
    {
        if (!await db.Accounts.AnyAsync(a => a.Id == id && a.IsService && !a.IsAgent, cancellationToken))
        {
            throw new EntityNotFoundException(typeof(Account), id);
        }
    }, cancellationToken: cancellationToken);

    /// <summary>The account's own client, so one account's page never reaches another's. Else 404.</summary>
    private Task ClientAsync(Guid id, Guid clientId, CancellationToken cancellationToken) => guardDb.RunAsync(async db =>
    {
        if (!await db.ServiceClients.AnyAsync(c => c.Id == clientId && c.AccountId == id, cancellationToken))
        {
            throw new EntityNotFoundException(typeof(ServiceClient), clientId);
        }
    }, cancellationToken: cancellationToken);
}
