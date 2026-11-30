using AbpGuard;
using AbpGuard.Acting;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Volo.Abp;
using Volo.Abp.AspNetCore.Mvc;
using Volo.Abp.Modularity;

namespace AbpTemplates;

/// <summary>
/// Templates over HTTP (<c>api/templates</c>): <c>[DependsOn(typeof(AbpTemplatesHttpApiModule))]</c> in the host's module,
/// which brings <see cref="AbpTemplatesModule"/>. Who may manage the site's and a scope's templates is the host's
/// <see cref="ITemplateRights"/>; by default site admins (<see cref="GuardPolicies.Admin"/>) manage the site's, and a
/// scope's need the host's own.
/// </summary>
[DependsOn(typeof(AbpTemplatesModule), typeof(AbpGuardActingModule))]
public class AbpTemplatesHttpApiModule : AbpModule
{
    public override void PreConfigureServices(ServiceConfigurationContext context) =>
        PreConfigure<IMvcBuilder>(mvc => mvc.AddApplicationPartIfNotExists(typeof(AbpTemplatesHttpApiModule).Assembly));

    public override void ConfigureServices(ServiceConfigurationContext context) =>
        context.Services.TryAddTransient<ITemplateRights, AdminTemplateRights>();
}

/// <summary>Who may manage templates: the site's, and a scope's.</summary>
public interface ITemplateRights
{
    /// <summary>Refuses (403) unless the caller may manage the templates of the scope (null: the site's).</summary>
    Task EnsureMayManageAsync(Guid? scopeId, CancellationToken cancellationToken);

    /// <summary>
    /// The scope by the key people know it by, when the caller manages its templates; refuses otherwise (404 when there's
    /// none they may see, 403 when they may only see it). The default has no scopes.
    /// </summary>
    Task<Guid> ManagedScopeAsync(string scope, CancellationToken cancellationToken) =>
        throw new UserFriendlyException("This application doesn't manage a scope's templates here.", GuardErrorCodes.Forbidden);

    /// <summary>
    /// The message templates a scope may word its own way (those sent about it); the host refuses, with why, a scope
    /// that sends none. The default: none.
    /// </summary>
    Task<IReadOnlyCollection<string>> ScopeMessagesAsync(Guid scopeId, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyCollection<string>>([]);
}

/// <summary>
/// The default: site admins (<see cref="GuardPolicies.Admin"/>) manage the site's templates; a scope's need the host's own
/// rights. Without that policy (an application without AbpGuard), no one does until the host registers its own.
/// </summary>
public sealed class AdminTemplateRights(
    IAuthorizationService authorization, IAuthorizationPolicyProvider policies, Microsoft.AspNetCore.Http.IHttpContextAccessor http) : ITemplateRights
{
    public async Task EnsureMayManageAsync(Guid? scopeId, CancellationToken cancellationToken)
    {
        if (scopeId is not null)
        {
            throw new UserFriendlyException("This application doesn't manage a scope's templates here.", GuardErrorCodes.Forbidden);
        }

        if (await policies.GetPolicyAsync(GuardPolicies.Admin) is not { } admins)
        {
            throw new UserFriendlyException(
                "No one manages templates here yet: the application registers an ITemplateRights, or uses AbpGuard for its site admins.",
                GuardErrorCodes.Forbidden);
        }

        if (http.HttpContext?.User is not { } user || !(await authorization.AuthorizeAsync(user, admins)).Succeeded)
        {
            throw new UserFriendlyException("Only a site admin manages the site's templates.", GuardErrorCodes.Forbidden);
        }
    }
}
