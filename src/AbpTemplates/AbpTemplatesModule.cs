using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Volo.Abp.EntityFrameworkCore;
using Volo.Abp.Modularity;

namespace AbpTemplates;

/// <summary>
/// Templates: the application lists this module in its DependsOn, maps the tables in its own context
/// (<see cref="TemplatesModel.ConfigureTemplates"/>, the context replacing <see cref="ITemplatesDbContext"/>), registers
/// its templates (<see cref="AbpTemplatesOptions.Add"/>), and gives its languages, time zone and globals
/// (<see cref="ITemplateLanguages"/>, <see cref="ITemplateSite"/>) and its audit (<see cref="ITemplateAudit"/>), or keeps
/// the defaults: the languages and time zone in "Templates", and the log.
/// </summary>
[DependsOn(typeof(AbpEntityFrameworkCoreModule))]
public class AbpTemplatesModule : AbpModule
{
    public override void ConfigureServices(ServiceConfigurationContext context)
    {
        Microsoft.Extensions.Configuration.IConfiguration configuration = context.Services.GetConfiguration();
        context.Services.Configure<AbpTemplatesOptions>(configuration.GetSection(AbpTemplatesOptions.Section));
        context.Services.Configure<DocumentsOptions>(configuration.GetSection(DocumentsOptions.Section));
        context.Services.TryAddSingleton<TemplateCatalog>();
        context.Services.TryAddTransient<ITemplateLanguages, OptionsTemplateLanguages>();
        context.Services.TryAddSingleton<ITemplateSite, OptionsTemplateSite>();
        context.Services.TryAddTransient<ITemplateAudit, LoggedTemplateAudit>();
        context.Services.AddHttpClient(DocumentRenderer.HttpClientName);
    }
}
