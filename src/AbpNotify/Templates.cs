using System.Collections;
using System.Globalization;
using System.Text.RegularExpressions;
using Markdig;
using Markdig.Syntax;
using Markdig.Renderers;
using Markdig.Renderers.Html;
using Markdig.Renderers.Html.Inlines;
using Markdig.Syntax.Inlines;
using Microsoft.Extensions.Options;

namespace AbpNotify;

/// <summary>A template rendered for one recipient: the language it came in, and what it says.</summary>
public sealed record NotifyRendered(string Language, string? Subject, string Markdown, string Text, string Html);

/// <summary>A template that couldn't render: the message fails, and its log says why.</summary>
public sealed class NotifyTemplateException(string message) : Exception(message);

/// <summary>
/// The application's templates, as the outbox renders them: whether one exists, its kind (<see cref="NotifyTemplateKinds"/>),
/// whether what it carries is a secret (a link or a code: sent once, never kept), and one rendered for a recipient in a
/// language and time zone. Without one of the application's own, the package's renders the templates registered in
/// <see cref="NotifyTemplateOptions"/>.
/// </summary>
public interface INotifyTemplates
{
    bool Has(string key);

    string KindOf(string key);

    bool IsSecret(string key);

    /// <summary>The site's time zone, for recipients who have none.</summary>
    string DefaultTimeZone { get; }

    /// <summary>Throws <see cref="NotifyTemplateException"/> when it doesn't render.</summary>
    Task<NotifyRendered> RenderAsync(string key, Guid? scopeId, string? language, string timeZone, IReadOnlyDictionary<string, object?> model,
        CancellationToken cancellationToken);
}

/// <summary>A template's text in one language: a subject (mail only) and a body, Markdown, with <c>{{ name }}</c> placeholders.</summary>
public sealed record NotifyTemplateText(string? Subject, string Body);

/// <summary>A template a host registers: its key, its kind, whether it carries a secret, and its texts by language (English first by default).</summary>
public sealed record NotifyTemplate(string Key, string Kind, IReadOnlyDictionary<string, NotifyTemplateText> Texts, bool Secret = false);

/// <summary>The templates the package's renderer has: the host's kinds, and those of packages built on it.</summary>
public sealed class NotifyTemplateOptions
{
    public Dictionary<string, NotifyTemplate> Templates { get; } = new(StringComparer.Ordinal);

    /// <summary>The language a template falls back to when it hasn't the one asked for.</summary>
    public string DefaultLanguage { get; set; } = "en";

    public string TimeZone { get; set; } = "UTC";

    public NotifyTemplateOptions Add(NotifyTemplate template)
    {
        Templates[template.Key] = template;
        return this;
    }
}

/// <summary>
/// The package's renderer, for a host without an engine of its own: <c>{{ name }}</c> and <c>{{ a.b }}</c> placeholders
/// filled from the model, the Markdown turned into text and HTML. Safe for what people type: HTML in a value or a template
/// is text, never markup, and a link goes only to http, https or mailto (any other is dropped, its words kept).
/// </summary>
public sealed partial class NotifyTemplateRenderer(IOptions<NotifyTemplateOptions> options) : INotifyTemplates
{
    private static readonly MarkdownPipeline Pipeline = new MarkdownPipelineBuilder().DisableHtml().Build();

    private static readonly string[] SafeSchemes = ["http", "https", "mailto"];

    public bool Has(string key) => options.Value.Templates.ContainsKey(key);

    public string KindOf(string key) => Find(key).Kind;

    public bool IsSecret(string key) => options.Value.Templates.TryGetValue(key, out NotifyTemplate? t) && t.Secret;

    public string DefaultTimeZone => options.Value.TimeZone;

    public Task<NotifyRendered> RenderAsync(string key, Guid? scopeId, string? language, string timeZone, IReadOnlyDictionary<string, object?> model,
        CancellationToken cancellationToken)
    {
        NotifyTemplate template = Find(key);
        (string lang, NotifyTemplateText text) = Pick(template, language);
        TimeZoneInfo zone = Zone(timeZone);
        string? subject = text.Subject is null ? null : Fill(text.Subject, model, lang, zone);
        string markdown = Fill(text.Body, model, lang, zone);
        MarkdownDocument document = Markdown.Parse(markdown, Pipeline);
        foreach (LinkInline link in document.Descendants<LinkInline>().ToList())
        {
            if (!Safe(link.Url))
            {
                // Its words stay, without the link.
                ContainerInline parent = link.Parent!;
                Inline? first = link.FirstChild;
                while (first is not null)
                {
                    Inline next = first.NextSibling!;
                    first.Remove();
                    link.InsertBefore(first);
                    first = next;
                }

                link.Remove();
                _ = parent;
            }
        }

        string html = document.ToHtml(Pipeline);
        return Task.FromResult(new NotifyRendered(lang, subject, markdown, Plain(document), html));
    }

    /// <summary>The plain-text part: what the Markdown says without its marks, a link as "text (address)" so it can be followed.</summary>
    private static string Plain(MarkdownDocument document)
    {
        using StringWriter writer = new();
        HtmlRenderer renderer = new(writer) { EnableHtmlForBlock = false, EnableHtmlForInline = false, EnableHtmlEscape = false };
        Pipeline.Setup(renderer);
        if (renderer.ObjectRenderers.FindExact<LinkInlineRenderer>() is { } links)
        {
            renderer.ObjectRenderers.Remove(links);
        }

        renderer.ObjectRenderers.Insert(0, new PlainLink());
        renderer.Render(document);
        writer.Flush();
        return writer.ToString().Trim();
    }

    /// <summary>A link in plain text: its words, then its address in brackets unless the words are the address.</summary>
    private sealed class PlainLink : HtmlObjectRenderer<LinkInline>
    {
        protected override void Write(HtmlRenderer renderer, LinkInline link)
        {
            string words = string.Concat(link.Descendants<LiteralInline>().Select(l => l.Content.ToString()));
            renderer.WriteChildren(link);
            if (link.Url is { Length: > 0 } url && !link.IsImage && url != words)
            {
                renderer.Write(" (").Write(url).Write(")");
            }
        }
    }

    private NotifyTemplate Find(string key) =>
        options.Value.Templates.TryGetValue(key, out NotifyTemplate? template) ? template : throw new NotifyTemplateException($"There's no template '{key}'.");

    private (string Language, NotifyTemplateText Text) Pick(NotifyTemplate template, string? language)
    {
        foreach (string candidate in new[] { language, language?.Split('-')[0], options.Value.DefaultLanguage }.OfType<string>())
        {
            if (template.Texts.TryGetValue(candidate, out NotifyTemplateText? text))
            {
                return (candidate, text);
            }
        }

        KeyValuePair<string, NotifyTemplateText> first = template.Texts.FirstOrDefault();
        return first.Value is null ? throw new NotifyTemplateException($"The template '{template.Key}' has no text.") : (first.Key, first.Value);
    }

    private static bool Safe(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return false;
        }

        return Uri.TryCreate(url.Trim(), UriKind.Absolute, out Uri? uri) && SafeSchemes.Contains(uri.Scheme, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Fills <c>{{ name }}</c> and <c>{{ a.b }}</c> from the model; a value that isn't there is empty.</summary>
    private static string Fill(string text, IReadOnlyDictionary<string, object?> model, string language, TimeZoneInfo zone) =>
        Placeholder().Replace(text, m => Value(model, m.Groups[1].Value, language, zone));

    /// <summary>The recipient's time zone (an IANA or Windows id), or UTC when the server doesn't know it.</summary>
    private static TimeZoneInfo Zone(string timeZone)
    {
        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById(timeZone);
        }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException or ArgumentException)
        {
            return TimeZoneInfo.Utc;
        }
    }

    private static string Value(IReadOnlyDictionary<string, object?> model, string path, string language, TimeZoneInfo zone)
    {
        object? current = model;
        foreach (string part in path.Split('.'))
        {
            current = current switch
            {
                IReadOnlyDictionary<string, object?> d => d.TryGetValue(part, out object? v) ? v : null,
                IDictionary d => d.Contains(part) ? d[part] : null,
                _ => null,
            };
        }

        return current switch
        {
            null => "",
            // A time, in the recipient's time zone: a value without a kind is taken as UTC, as the outbox's are.
            DateTime t => TimeZoneInfo.ConvertTimeFromUtc(t.Kind == DateTimeKind.Local ? t.ToUniversalTime() : DateTime.SpecifyKind(t, DateTimeKind.Utc), zone)
                .ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture),
            DateTimeOffset t => TimeZoneInfo.ConvertTime(t, zone).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture),
            IFormattable f => f.ToString(null, CultureInfo.GetCultureInfo(language)),
            _ => current.ToString() ?? "",
        };
    }

    [GeneratedRegex(@"\{\{\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\}\}", RegexOptions.None, 1000)]
    private static partial Regex Placeholder();
}
