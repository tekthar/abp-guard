using AbpNotify;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Volo.Abp.Modularity;

namespace AbpTemplates;

/// <summary>
/// AbpNotify's templates on AbpTemplates: <c>[DependsOn(typeof(AbpTemplatesNotifyModule))]</c> in the application's
/// module, and the outbox renders every message through <see cref="TemplateService"/> (<see cref="NotifyTemplatesOnAbpTemplates"/>).
/// The templates registered for AbpNotify's own renderer (<see cref="NotifyTemplateOptions"/>) join AbpTemplates'
/// catalog, unless one of the same key is there already.
/// </summary>
[DependsOn(typeof(AbpTemplatesModule), typeof(AbpNotifyModule))]
public class AbpTemplatesNotifyModule : AbpModule
{
    public override void ConfigureServices(ServiceConfigurationContext context)
    {
        context.Services.AddTransient<IConfigureOptions<AbpTemplatesOptions>, NotifyTemplatesInCatalog>();
        context.Services.Replace(ServiceDescriptor.Transient<INotifyTemplates, NotifyTemplatesOnAbpTemplates>());
    }
}

/// <summary>
/// The outbox's templates, rendered by AbpTemplates, keeping the outbox's contract: the reader's language, then the one
/// without its region, then the default; a template or text that's missing or doesn't render fails the message with its
/// reason (<see cref="NotifyTemplateException"/>); whether a template carries a secret is its definition's.
/// </summary>
public sealed class NotifyTemplatesOnAbpTemplates(TemplateService templates) : INotifyTemplates
{
    public bool Has(string key) => templates.Has(key);

    public string KindOf(string key) => templates.Find(key)?.Kind ?? throw new NotifyTemplateException($"There's no template '{key}'.");

    public bool IsSecret(string key) => templates.Find(key)?.Secret ?? false;

    public string DefaultTimeZone => templates.SiteTimeZone;

    public async Task<NotifyRendered> RenderAsync(string key, Guid? scopeId, string? language, string timeZone, IReadOnlyDictionary<string, object?> model,
        CancellationToken cancellationToken)
    {
        try
        {
            RenderedTemplate rendered = await templates.RenderAsync(key, scopeId, language, timeZone, model, cancellationToken);
            return new NotifyRendered(rendered.Language, rendered.Subject, rendered.Markdown, rendered.Text, rendered.Html);
        }
        catch (TemplateException ex)
        {
            throw new NotifyTemplateException(ex.Message);
        }
    }
}

/// <summary>The templates registered for AbpNotify's renderer, as AbpTemplates' definitions: their texts become the built-in ones.</summary>
internal sealed class NotifyTemplatesInCatalog(IOptions<NotifyTemplateOptions> notify) : IConfigureOptions<AbpTemplatesOptions>
{
    public void Configure(AbpTemplatesOptions options)
    {
        HashSet<string> known = [.. options.Definitions.Select(d => d.Key)];
        foreach (NotifyTemplate template in notify.Value.Templates.Values.Where(t => !known.Contains(t.Key) && t.Texts.Count > 0))
        {
            Dictionary<string, TemplateText> texts = template.Texts.ToDictionary(t => t.Key, t => new TemplateText(t.Value.Subject, t.Value.Body), StringComparer.OrdinalIgnoreCase);
            if (!texts.ContainsKey(options.SourceLanguage))
            {
                // AbpTemplates keeps every template's text in its source language: the outbox's default language stands in.
                texts[options.SourceLanguage] = texts.GetValueOrDefault(notify.Value.DefaultLanguage) ?? texts.Values.First();
            }

            options.Add(new TemplateDefinition(template.Key, template.Kind, new Dictionary<string, string> { [options.SourceLanguage] = template.Key },
                new Dictionary<string, string>(), texts, [], new Dictionary<string, object?>()) { Secret = template.Secret });
        }
    }
}
