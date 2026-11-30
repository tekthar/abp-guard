using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Volo.Abp;
using Volo.Abp.DependencyInjection;
using Volo.Abp.Domain.Entities;

namespace AbpTemplates;

/// <summary>
/// A template as admins see it: what it's for, its variables, the built-in texts and the site's own; for a scope, also the
/// scope's own (null on the site's pages), which comes before the site's.
/// </summary>
public sealed record MessageTemplateDto(
    string Key, string Kind, string Name, string Description, List<MessageTemplateVariableDto> Variables, Dictionary<string, TemplateText> Defaults,
    Dictionary<string, TemplateText> Site, DateTime? UpdatedAt, Dictionary<string, TemplateText>? Scope = null);

public sealed record MessageTemplateVariableDto(string Name, string Description);

/// <summary>A template in a list: whether the site (or the scope) words it its own way, and the languages it has.</summary>
public sealed record MessageTemplateSummaryDto(string Key, string Kind, string Name, string Description, bool Overridden, List<string> Languages);

/// <summary>Texts for a template, by language, replacing what it had; none goes back to the layer below.</summary>
public sealed record MessageTemplateTextsInput(Dictionary<string, TemplateText> Texts);

/// <summary>A preview: in a language, of texts not saved yet when given, rendered with the template's sample.</summary>
public sealed record MessageTemplatePreviewInput(string? Language, Dictionary<string, TemplateText>? Texts, string? TimeZone);

/// <summary>
/// Renders templates for readers, and keeps the site's and scopes' own texts. A text comes from the scope's, else the
/// site's, else the built-in, in the reader's language or the nearest the template has (<see cref="TemplateLanguageSet.ChainFor"/>).
/// </summary>
public class TemplateService(TemplatesDb templatesDb, TemplateCatalog catalog, ITemplateLanguages languages, ITemplateSite site, ITemplateAudit audit)
    : ITransientDependency
{
    /// <summary>The site's time zone, for readers who have none.</summary>
    public string SiteTimeZone => site.TimeZone;

    public bool Has(string key) => catalog.Find(key) is not null;

    public TemplateDefinition? Find(string key) => catalog.Find(key);

    /// <summary>
    /// Renders a template with a model of plain values (text, numbers, dates, booleans, lists and dictionaries of them) for
    /// a reader: in their language, or the nearest the template has; dates in their time zone (the site's when null).
    /// Throws <see cref="TemplateException"/> when there's no such template, or it's wrong or goes over its limits.
    /// </summary>
    public async Task<RenderedTemplate> RenderAsync(string key, Guid? scopeId, string? language, string? timeZone, IReadOnlyDictionary<string, object?> model,
        CancellationToken cancellationToken = default)
    {
        TemplateDefinition definition = catalog.Find(key) ?? throw new TemplateException($"There's no template '{key}'.");
        Dictionary<string, TemplateText> texts = Layered(definition, await OverridesAsync(key, scopeId, cancellationToken));
        return await RenderAsync(texts, language, timeZone, model, cancellationToken);
    }

    /// <summary>Every template, with whether the site words it its own way and the languages it has.</summary>
    public async Task<List<MessageTemplateSummaryDto>> ListAsync(CancellationToken ct)
    {
        Dictionary<string, Dictionary<string, TemplateText>> own = await templatesDb.RunAsync(db => db.MessageTemplates.AsNoTracking().Where(t => t.ScopeId == null)
            .ToDictionaryAsync(t => t.Key, t => t.Texts, ct), ct);
        return [.. catalog.All.Select(d => new MessageTemplateSummaryDto(d.Key, d.Kind, Pick(d.Names, d.Key), Pick(d.Descriptions, ""), own.ContainsKey(d.Key),
            [.. Layered(d, [own.GetValueOrDefault(d.Key)]).Keys.Order(StringComparer.Ordinal)]))];
    }

    public async Task<MessageTemplateDto> GetAsync(string key, CancellationToken ct)
    {
        TemplateDefinition definition = Definition(key);
        MessageTemplate? own = await templatesDb.RunAsync(db => db.MessageTemplates.AsNoTracking().FirstOrDefaultAsync(t => t.ScopeId == null && t.Key == key, ct), ct);
        return Dto(definition, own);
    }

    /// <summary>
    /// The site's texts for a template, replacing what it had: each language must be one of the site's, a mail needs a
    /// subject, and each text must parse and render with the template's sample, so a broken template is refused before
    /// anyone gets it.
    /// </summary>
    public async Task<MessageTemplateDto> SaveAsync(string key, MessageTemplateTextsInput input, Guid actor, CancellationToken ct)
    {
        TemplateDefinition definition = Definition(key);
        await RefuseProblemsAsync(key, input.Texts, ct);
        MessageTemplate? stored = await templatesDb.RunAsync(db => WriteAsync(db, null, key, input.Texts, actor, ct), ct, requiresNew: true);
        await audit.WriteAsync(TemplateAuditTypes.MessageSaved, "MessageTemplate", stored?.Id, key, new { scope = (Guid?)null, languages = input.Texts.Keys }, ct);
        return Dto(definition, stored);
    }

    /// <summary>The templates a scope may word its own way, each with whether it has, and its languages after the scope's and the site's texts.</summary>
    public async Task<List<MessageTemplateSummaryDto>> ScopeListAsync(Guid scopeId, IReadOnlyCollection<string> keys, CancellationToken ct)
    {
        string[] wanted = [.. keys];
        List<MessageTemplate> rows = await templatesDb.RunAsync(db => db.MessageTemplates.AsNoTracking()
            .Where(t => wanted.Contains(t.Key) && (t.ScopeId == null || t.ScopeId == scopeId)).ToListAsync(ct), ct);
        return [.. catalog.All.Where(d => wanted.Contains(d.Key)).Select(d =>
        {
            Dictionary<string, TemplateText>? own = rows.FirstOrDefault(r => r.Key == d.Key && r.ScopeId == scopeId)?.Texts;
            Dictionary<string, TemplateText>? siteTexts = rows.FirstOrDefault(r => r.Key == d.Key && r.ScopeId == null)?.Texts;
            return new MessageTemplateSummaryDto(d.Key, d.Kind, Pick(d.Names, d.Key), Pick(d.Descriptions, ""), own is not null,
                [.. Layered(d, [own, siteTexts]).Keys.Order(StringComparer.Ordinal)]);
        })];
    }

    /// <summary>A template as a scope has it: the built-in texts, the site's, and the scope's own.</summary>
    public async Task<MessageTemplateDto> GetScopeAsync(Guid scopeId, string key, CancellationToken ct)
    {
        TemplateDefinition definition = Definition(key);
        List<MessageTemplate> rows = await templatesDb.RunAsync(db => db.MessageTemplates.AsNoTracking()
            .Where(t => t.Key == key && (t.ScopeId == null || t.ScopeId == scopeId)).ToListAsync(ct), ct);
        MessageTemplate? own = rows.FirstOrDefault(r => r.ScopeId == scopeId);
        return Dto(definition, rows.FirstOrDefault(r => r.ScopeId == null)) with { Scope = own?.Texts ?? [], UpdatedAt = own?.UpdatedAt };
    }

    /// <summary>A scope's own texts: every template it has words of its own for (to keep with the scope's configuration).</summary>
    public Task<Dictionary<string, Dictionary<string, TemplateText>>> ScopeTextsAsync(Guid scopeId, CancellationToken ct) =>
        templatesDb.RunAsync(db => db.MessageTemplates.AsNoTracking().Where(t => t.ScopeId == scopeId).ToDictionaryAsync(t => t.Key, t => t.Texts, ct), ct);

    /// <summary>A scope's texts for a template, replacing what it had (none: back to the site's), checked like the site's.</summary>
    public async Task SaveScopeAsync(Guid scopeId, string key, Dictionary<string, TemplateText>? texts, Guid actor, CancellationToken ct)
    {
        await RefuseProblemsAsync(key, texts, ct);
        MessageTemplate? stored = await templatesDb.RunAsync(db => WriteAsync(db, scopeId, key, texts, actor, ct), ct, requiresNew: true);
        await audit.WriteAsync(TemplateAuditTypes.MessageSaved, "MessageTemplate", stored?.Id, key, new { scope = scopeId, languages = texts?.Keys }, ct);
    }

    /// <summary>A scope deleted for good: its own texts go.</summary>
    public Task<int> ForgetScopeAsync(Guid scopeId, CancellationToken ct) =>
        templatesDb.RunAsync(db => db.MessageTemplates.Where(t => t.ScopeId == scopeId).ExecuteDeleteAsync(ct), ct, requiresNew: true);

    /// <summary>
    /// What's wrong with texts for a template: a language the site doesn't have, a mail without a subject, a text that
    /// doesn't parse or render with the template's sample. Empty when they're fine.
    /// </summary>
    public async Task<List<string>> CheckAsync(string key, Dictionary<string, TemplateText>? texts, CancellationToken ct)
    {
        if (catalog.Find(key) is not { } definition)
        {
            return [$"There's no template '{key}'."];
        }

        TemplateLanguageSet set = await languages.SnapshotAsync(ct);
        List<string> problems = [];
        foreach ((string language, TemplateText text) in texts ?? [])
        {
            if (set.Find(language) is null)
            {
                problems.Add($"'{language}' isn't one of the site's languages.");
                continue;
            }

            if (definition.Kind == TemplateKinds.Email && string.IsNullOrWhiteSpace(text.Subject))
            {
                problems.Add($"{language}: a mail needs a subject.");
            }

            try
            {
                await RenderAsync(new Dictionary<string, TemplateText> { [language] = text }, language, null, definition.Sample, ct);
            }
            catch (TemplateException ex)
            {
                problems.Add($"{language}: {ex.Message}");
            }
        }

        return problems;
    }

    /// <summary>A preview with the template's sample: of the texts given, else of what's saved; for a scope, over its texts and the site's.</summary>
    public async Task<RenderedTemplate> PreviewAsync(string key, MessageTemplatePreviewInput input, CancellationToken ct, Guid? scopeId = null)
    {
        TemplateDefinition definition = Definition(key);
        Dictionary<string, TemplateText> texts = input.Texts is { Count: > 0 } given
            ? Layered(definition, scopeId is null ? [given] : [given, .. await OverridesAsync(key, scopeId, ct)])
            : Layered(definition, await OverridesAsync(key, scopeId, ct));
        try
        {
            return await RenderAsync(texts, input.Language, input.TimeZone, definition.Sample, ct);
        }
        catch (TemplateException ex)
        {
            throw new UserFriendlyException(ex.Message);
        }
    }

    private async Task RefuseProblemsAsync(string key, Dictionary<string, TemplateText>? texts, CancellationToken ct)
    {
        List<string> problems = await CheckAsync(key, texts, ct);
        if (problems.Count > 0)
        {
            throw new UserFriendlyException(string.Join(" ", problems));
        }
    }

    /// <summary>Puts a site's (no scope) or a scope's texts for a template in place; none removes them.</summary>
    private static async Task<MessageTemplate?> WriteAsync(ITemplatesDbContext db, Guid? scopeId, string key, Dictionary<string, TemplateText>? texts, Guid actor,
        CancellationToken ct)
    {
        MessageTemplate? stored = await db.MessageTemplates.FirstOrDefaultAsync(t => t.ScopeId == scopeId && t.Key == key, ct);
        if (texts is not { Count: > 0 })
        {
            if (stored is not null)
            {
                db.MessageTemplates.Remove(stored);
            }

            return null;
        }

        if (stored is null)
        {
            stored = new MessageTemplate(Guid.NewGuid(), scopeId, key);
            await db.MessageTemplates.AddAsync(stored, ct);
        }

        stored.Texts = texts.ToDictionary(t => t.Key, t => new TemplateText(t.Value.Subject?.Trim(), t.Value.Body));
        stored.UpdatedBy = actor;
        stored.UpdatedAt = DateTime.UtcNow;
        return stored;
    }

    private async Task<RenderedTemplate> RenderAsync(Dictionary<string, TemplateText> texts, string? language, string? timeZone, IReadOnlyDictionary<string, object?> model,
        CancellationToken ct)
    {
        TemplateLanguageSet set = await languages.SnapshotAsync(ct);
        string code = set.ChainFor(language).FirstOrDefault(texts.ContainsKey)
            ?? texts.Keys.FirstOrDefault(k => string.Equals(k, catalog.SourceLanguage, StringComparison.OrdinalIgnoreCase)) ?? texts.Keys.First();
        TemplateText text = texts[code];
        string direction = set.Find(code)?.Direction ?? TemplateLanguages.DirectionOf(code);
        TimeZoneInfo zone = TimeZoneInfo.TryFindSystemTimeZoneById(timeZone ?? "", out TimeZoneInfo? chosen) ? chosen
            : TimeZoneInfo.TryFindSystemTimeZoneById(site.TimeZone, out TimeZoneInfo? siteZone) ? siteZone : TimeZoneInfo.Utc;
        CultureInfo culture = Culture(code);
        Dictionary<string, object?> values = new(site.Globals(code));
        foreach ((string name, object? value) in model)
        {
            values[name] = value;
        }

        string? subject = text.Subject is null ? null
            : string.Join(' ', (await TemplateEngine.RenderAsync(text.Subject, values, zone, culture, markdown: false)).Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)).Trim();
        string markdown = await TemplateEngine.RenderAsync(text.Body, values, zone, culture, markdown: true);
        return new RenderedTemplate(code, direction, subject, markdown, TemplateEngine.Html(markdown, direction), TemplateEngine.Text(markdown));
    }

    /// <summary>The scope's texts and the site's, nearest first; missing layers are empty.</summary>
    private async Task<List<Dictionary<string, TemplateText>?>> OverridesAsync(string key, Guid? scopeId, CancellationToken ct)
    {
        List<MessageTemplate> rows = await templatesDb.RunAsync(db => db.MessageTemplates.AsNoTracking()
            .Where(t => t.Key == key && (t.ScopeId == null || (scopeId != null && t.ScopeId == scopeId))).ToListAsync(ct), ct);
        return [rows.FirstOrDefault(r => r.ScopeId != null)?.Texts, rows.FirstOrDefault(r => r.ScopeId == null)?.Texts];
    }

    /// <summary>Each language from the nearest layer that has it, over the built-in defaults.</summary>
    private static Dictionary<string, TemplateText> Layered(TemplateDefinition definition, IEnumerable<Dictionary<string, TemplateText>?> nearestFirst)
    {
        Dictionary<string, TemplateText> texts = new(definition.Defaults, StringComparer.OrdinalIgnoreCase);
        foreach (Dictionary<string, TemplateText>? layer in nearestFirst.Reverse())
        {
            foreach ((string language, TemplateText text) in layer ?? [])
            {
                texts[language] = text;
            }
        }

        return texts;
    }

    private TemplateDefinition Definition(string key) => catalog.Find(key) ?? throw new EntityNotFoundException(typeof(TemplateDefinition), key);

    private MessageTemplateDto Dto(TemplateDefinition d, MessageTemplate? own) =>
        new(d.Key, d.Kind, Pick(d.Names, d.Key), Pick(d.Descriptions, ""),
            [.. d.Variables.Concat(site.GlobalVariables).Select(v => new MessageTemplateVariableDto(v.Name, Pick(v.Descriptions, "")))],
            new Dictionary<string, TemplateText>(d.Defaults), own?.Texts ?? [], own?.UpdatedAt);

    /// <summary>A name in the language people see the page in: theirs, without its region, English, else the first there is.</summary>
    internal static string Pick(IReadOnlyDictionary<string, string> names, string fallback)
    {
        CultureInfo ui = CultureInfo.CurrentUICulture;
        return names.GetValueOrDefault(ui.Name) ?? names.GetValueOrDefault(ui.TwoLetterISOLanguageName) ?? names.GetValueOrDefault("en")
            ?? names.Values.FirstOrDefault() ?? fallback;
    }

    internal static CultureInfo Culture(string code)
    {
        try
        {
            return CultureInfo.GetCultureInfo(code);
        }
        catch (CultureNotFoundException)
        {
            return CultureInfo.InvariantCulture;
        }
    }
}
