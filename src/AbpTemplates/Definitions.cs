using System.Collections.Concurrent;

namespace AbpTemplates;

/// <summary>A template's text in one language: a subject (mail only) and a Markdown body, both Liquid.</summary>
public sealed record TemplateText(string? Subject, string Body);

/// <summary>A variable a template can use, with what it holds, by language.</summary>
public sealed record TemplateVariable(string Name, IReadOnlyDictionary<string, string> Descriptions);

/// <summary>
/// What a template is for, as the code that sends it registers it: its key (<c>module.purpose</c>), its kind
/// (<see cref="TemplateKinds"/>), its names and descriptions by language, the built-in texts by language, the variables
/// it fills, a model to preview it with, and whether what it carries is a secret (a link or a code: sent once, never kept).
/// </summary>
public sealed record TemplateDefinition(
    string Key, string Kind, IReadOnlyDictionary<string, string> Names, IReadOnlyDictionary<string, string> Descriptions,
    IReadOnlyDictionary<string, TemplateText> Defaults, IReadOnlyList<TemplateVariable> Variables, IReadOnlyDictionary<string, object?> Sample)
{
    public bool Secret { get; init; }
}

/// <summary>What a template is: the kinds are open, these are the ones the package knows.</summary>
public static class TemplateKinds
{
    /// <summary>A mail: a subject and a body.</summary>
    public const string Email = "email";

    /// <summary>A short message for chat channels and pushes: a body only.</summary>
    public const string Message = "message";

    /// <summary>Text that becomes part of an item, such as a request's description from a mail.</summary>
    public const string Record = "record";

    public static readonly IReadOnlyList<string> All = [Email, Message, Record];
}

/// <summary>
/// A template rendered for one reader: the language it came in (theirs, else the nearest it has) and its direction, the
/// subject, and the body as Markdown, as HTML and as plain text.
/// </summary>
public sealed record RenderedTemplate(string Language, string Direction, string? Subject, string Markdown, string Html, string Text);

/// <summary>
/// The templates the application's modules and plugins registered, by key. A module registers its own in its
/// ConfigureServices (<c>Configure&lt;AbpTemplatesOptions&gt;(o =&gt; o.Add(...))</c>) or at any time on this.
/// </summary>
public sealed class TemplateCatalog
{
    private readonly ConcurrentDictionary<string, TemplateDefinition> _definitions = new(StringComparer.Ordinal);

    public TemplateCatalog(Microsoft.Extensions.Options.IOptions<AbpTemplatesOptions> options)
    {
        foreach (TemplateDefinition definition in options.Value.Definitions)
        {
            Register(definition, options.Value.SourceLanguage);
        }

        SourceLanguage = options.Value.SourceLanguage;
    }

    /// <summary>The language every template has a built-in text in.</summary>
    public string SourceLanguage { get; }

    public void Register(TemplateDefinition definition) => Register(definition, SourceLanguage);

    public TemplateDefinition? Find(string key) => _definitions.GetValueOrDefault(key);

    public IReadOnlyList<TemplateDefinition> All => [.. _definitions.Values.OrderBy(d => d.Key, StringComparer.Ordinal)];

    private void Register(TemplateDefinition definition, string source)
    {
        if (string.IsNullOrWhiteSpace(definition.Key) || definition.Key.Length > 100)
        {
            throw new ArgumentException("A template's key is 1 to 100 characters.", nameof(definition));
        }

        if (string.IsNullOrWhiteSpace(definition.Kind) || definition.Kind.Length > 32)
        {
            throw new ArgumentException($"Template {definition.Key} needs a kind.", nameof(definition));
        }

        if (!definition.Defaults.ContainsKey(source))
        {
            throw new ArgumentException($"Template {definition.Key} needs a default in {source}.", nameof(definition));
        }

        _definitions[definition.Key] = definition;
    }
}

/// <summary>AbpTemplates' settings (<c>Templates</c>), and the templates registered in code.</summary>
public class AbpTemplatesOptions
{
    public const string Section = "Templates";

    /// <summary>The language every template has a built-in text in; English by default.</summary>
    public string SourceLanguage { get; set; } = "en";

    /// <summary>The site's time zone, for readers who have none, when the application gives no <see cref="ITemplateSite"/>.</summary>
    public string TimeZone { get; set; } = "UTC";

    /// <summary>
    /// The site's languages, when the application gives no <see cref="ITemplateLanguages"/>: the first is the default;
    /// none means only <see cref="SourceLanguage"/>. (Empty by default: a list setting adds to what's there.)
    /// </summary>
    public List<string> Languages { get; set; } = [];

    public List<TemplateDefinition> Definitions { get; } = [];

    public AbpTemplatesOptions Add(TemplateDefinition definition)
    {
        Definitions.Add(definition);
        return this;
    }
}
