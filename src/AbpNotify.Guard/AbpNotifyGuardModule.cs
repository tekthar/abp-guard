using AbpGuard;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Volo.Abp.Modularity;

namespace AbpNotify.Guard;

/// <summary>
/// How the bridge behaves: whether it declares the message log in Guard's data map, with its export, erasure and
/// retention (on by default; an application that declares its own turns it off), and the store's key.
/// </summary>
public sealed class NotifyGuardOptions
{
    public bool PersonalData { get; set; } = true;

    public string Store { get; set; } = "notify.mail-log";
}

/// <summary>
/// Guard's mail through AbpNotify: <see cref="IGuardMessenger"/> sent through the outbox (to email, and to the person's
/// other channels for a code), Guard's texts as the outbox's templates unless the application has its own, and the
/// message log in Guard's data map. Adds AbpNotify's mail (<see cref="NotifyMailServices.AddNotifyMail"/>): the
/// application maps its tables and gives its purpose, step-up and names (<see cref="NotifyMailOptions"/>).
/// </summary>
[DependsOn(typeof(AbpNotifyModule), typeof(AbpGuardModule))]
public class AbpNotifyGuardModule : AbpModule
{
    public override void ConfigureServices(ServiceConfigurationContext context)
    {
        context.Services.AddNotifyMail();
        context.Services.AddOptions<NotifyGuardOptions>();
        // Guard's own default writes to a pickup folder; this one sends through the outbox.
        context.Services.Replace(ServiceDescriptor.Transient<IGuardMessenger, NotifyGuardMessenger>());
        context.Services.AddTransient<IConfigureOptions<NotifyTemplateOptions>, GuardTemplatesInOutbox>();
        context.Services.AddTransient<IPostConfigureOptions<NotifyMailOptions>, GuardSweepsTheLog>();
        context.Services.AddTransient<INotifyMailHolds, GuardMailHolds>();
        context.Services.AddTransient<NotifyMailPersonalData>();
        context.Services.AddTransient<IPersonalDataDeclarations>(sp => sp.GetRequiredService<NotifyMailPersonalData>());
        context.Services.AddTransient<IPersonalDataExporter>(sp => sp.GetRequiredService<NotifyMailPersonalData>());
        context.Services.AddTransient<IPersonalDataEraser>(sp => sp.GetRequiredService<NotifyMailPersonalData>());
        context.Services.AddTransient<IPersonalDataSweeper>(sp => sp.GetRequiredService<NotifyMailPersonalData>());
    }
}

/// <summary>While the log is in Guard's data map, Guard's retention sweeps it on the period admins set: the worker doesn't prune it too.</summary>
internal sealed class GuardSweepsTheLog(IOptions<NotifyGuardOptions> guard) : IPostConfigureOptions<NotifyMailOptions>
{
    public void PostConfigure(string? name, NotifyMailOptions options)
    {
        if (guard.Value.PersonalData)
        {
            options.PruneLog = false;
        }
    }
}

/// <summary>Guard's texts (the host's where it rewords them) as the package's templates: a link's or a code's a secret.</summary>
internal sealed class GuardTemplatesInOutbox(IOptions<GuardOptions> guard) : IConfigureOptions<NotifyTemplateOptions>
{
    public void Configure(NotifyTemplateOptions options)
    {
        foreach (GuardMessageTemplate template in GuardMessageTemplates.For(guard.Value.Texts))
        {
            if (options.Templates.ContainsKey(template.Key))
            {
                continue; // the application's own wording
            }

            options.Add(new NotifyTemplate(template.Key, template.Email ? NotifyTemplateKinds.Email : NotifyTemplateKinds.Message,
                template.Texts.ToDictionary(t => t.Key, t => new NotifyTemplateText(t.Value.Subject, t.Value.Body)), GuardMessageKinds.CarriesSecret(template.Key)));
        }
    }
}
