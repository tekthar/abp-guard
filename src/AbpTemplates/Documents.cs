using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Json.Schema;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Volo.Abp;
using Volo.Abp.DependencyInjection;
using Volo.Abp.Domain.Entities;

namespace AbpTemplates;

/// <summary>Document templates' settings (<c>Templates:Documents</c>): where PDFs are made, and the largest file.</summary>
public sealed class DocumentsOptions
{
    public const string Section = "Templates:Documents";

    public GotenbergOptions Gotenberg { get; set; } = new();

    /// <summary>The largest file a document makes, in bytes (the page's HTML, and the PDF Gotenberg returns).</summary>
    public long MaxFileBytes { get; set; } = 20 * 1024 * 1024;

    /// <summary>The name the item a document is for has in its Liquid (<c>{{ item.key }}</c>); an application may call it otherwise.</summary>
    public string ItemName { get; set; } = "item";

    /// <summary>An item to preview a template with, when there's none.</summary>
    public Dictionary<string, object?> SampleItem { get; set; } = new()
    {
        ["key"] = "DEMO-1", ["title"] = "An item to preview with",
    };
}

public sealed class GotenbergOptions
{
    /// <summary>Gotenberg's address, as the servers reach it (<c>http://gotenberg:3000</c>); none: no PDFs, HTML only.</summary>
    public string? Url { get; set; }

    /// <summary>How long one PDF may take, in seconds (5 to 600).</summary>
    public int TimeoutSeconds { get; set; } = 60;
}

/// <summary>A document's formats.</summary>
public static class DocumentFormats
{
    public const string Pdf = "pdf";
    public const string Html = "html";

    public static readonly IReadOnlyList<string> All = [Pdf, Html];
}

/// <summary>One file a document made: its name, type and bytes.</summary>
public sealed record DocumentFile(string Name, string Format, string ContentType, byte[] Content);

/// <summary>A document's PDF couldn't be made: the service isn't set up, or it refused or failed.</summary>
public sealed class DocumentServiceException(string message) : UserFriendlyException(message);

/// <summary>A template as its admins see it. <c>Scope</c> is <c>site</c> or <c>scope</c>; a scope's list shows the site's it uses too.</summary>
public sealed record DocumentTemplateDto(
    Guid Id, string Key, string Scope, Dictionary<string, string> Names, string? Description, string? Language, string Html, string Css,
    JsonNode? DataSchema, JsonNode? Sample, DateTime UpdatedAt);

/// <summary>What's given to make or change a template: what's null stays as it was (a new one needs a key, names and HTML).</summary>
public sealed record DocumentTemplateInput(
    string? Key = null, Dictionary<string, string>? Names = null, string? Description = null, string? Language = null, string? Html = null, string? Css = null,
    JsonNode? DataSchema = null, JsonNode? Sample = null, bool ClearDataSchema = false);

/// <summary>A template as a picker or a tool lists it: what it's called and the data it takes.</summary>
public sealed record DocumentTemplateSummary(string Key, string Name, string? Description, JsonNode? DataSchema, string Scope);

/// <summary>A template ready to fill: the stored one, with its schema built.</summary>
public sealed record UsableTemplate(DocumentTemplate Template, JsonSchema? Schema);

/// <summary>
/// The site's and scopes' document templates. A scope uses its own and the site's; its own wins on the same key. Every
/// save is checked: the HTML's Liquid parses, the schema is a schema, and the sample fits it and renders.
/// </summary>
public sealed partial class DocumentTemplateService(TemplatesDb templatesDb, DocumentRenderer renderer, ITemplateAudit audit) : ITransientDependency
{
    public const int MaxHtml = 200_000;
    public const int MaxCss = 100_000;
    public const int MaxJson = 100_000;
    public const int MaxTemplates = 500;

    public const string SiteScope = "site";
    public const string OwnScope = "scope";

    /// <summary>A scope's own templates (none: the site's), and, for a scope, the site's it uses.</summary>
    public async Task<List<DocumentTemplateDto>> ListAsync(Guid? scopeId, CancellationToken ct) =>
        [.. (await RowsAsync(scopeId, ct)).OrderBy(t => t.ScopeId is null).ThenBy(t => t.Key, StringComparer.Ordinal).Select(Dto)];

    /// <summary>The templates a scope's documents may use: its own, and the site's it hasn't one of the same key for.</summary>
    public async Task<List<DocumentTemplateSummary>> UsableAsync(Guid? scopeId, string? language, CancellationToken ct) =>
        [.. Effective(await RowsAsync(scopeId, ct)).Select(t => new DocumentTemplateSummary(t.Key, Pick(t.Names, language, t.Key), t.Description, Parse(t.DataSchema),
            t.ScopeId is null ? SiteScope : OwnScope))];

    public async Task<DocumentTemplateDto> GetAsync(Guid? scopeId, string key, CancellationToken ct) =>
        Dto(await OwnAsync(scopeId, key, ct) ?? throw new EntityNotFoundException(typeof(DocumentTemplate), key));

    /// <summary>The template a document is made from, for a scope (its own, else the site's), or null when there's none.</summary>
    public async Task<UsableTemplate?> FindAsync(Guid? scopeId, string key, CancellationToken ct)
    {
        DocumentTemplate? found = Effective(await RowsAsync(scopeId, ct)).FirstOrDefault(t => t.Key == key);
        return found is null ? null : new UsableTemplate(found, found.DataSchema is { } schema ? BuildSchema(schema) : null);
    }

    public async Task<DocumentTemplateDto> CreateAsync(Guid? scopeId, DocumentTemplateInput input, Guid actor, CancellationToken ct)
    {
        string key = input.Key?.Trim().ToLowerInvariant() ?? "";
        if (!KeyPattern().IsMatch(key))
        {
            throw new UserFriendlyException("A template's key is 2 to 60 lowercase letters, digits and dashes, starting with a letter.");
        }

        DocumentTemplate template = new(Guid.NewGuid(), scopeId, key, actor);
        Apply(template, input with { Html = input.Html ?? "" }, creating: true);
        await CheckAsync(template, ct);
        await templatesDb.RunAsync(async db =>
        {
            if (await db.DocumentTemplates.AnyAsync(t => t.ScopeId == scopeId && t.Key == key, ct))
            {
                throw new UserFriendlyException($"There's already a template '{key}' here.");
            }

            if (await db.DocumentTemplates.CountAsync(t => t.ScopeId == scopeId, ct) >= MaxTemplates)
            {
                throw new UserFriendlyException($"The site or a scope has at most {MaxTemplates} document templates.");
            }

            await db.DocumentTemplates.AddAsync(template, ct);
        }, ct, requiresNew: true);
        await AuditAsync(TemplateAuditTypes.DocumentCreated, template, actor, ct);
        return Dto(template);
    }

    public async Task<DocumentTemplateDto> UpdateAsync(Guid? scopeId, string key, DocumentTemplateInput input, Guid actor, CancellationToken ct)
    {
        DocumentTemplate template = await templatesDb.RunAsync(async db =>
        {
            DocumentTemplate found = await db.DocumentTemplates.FirstOrDefaultAsync(t => t.ScopeId == scopeId && t.Key == key, ct)
                ?? throw new EntityNotFoundException(typeof(DocumentTemplate), key);
            Apply(found, input, creating: false);
            await CheckAsync(found, ct);
            found.UpdatedBy = actor;
            found.UpdatedAt = DateTime.UtcNow;
            return found;
        }, ct, requiresNew: true);
        await AuditAsync(TemplateAuditTypes.DocumentChanged, template, actor, ct);
        return Dto(template);
    }

    public async Task DeleteAsync(Guid? scopeId, string key, Guid actor, CancellationToken ct)
    {
        DocumentTemplate template = await templatesDb.RunAsync(async db =>
        {
            DocumentTemplate found = await db.DocumentTemplates.FirstOrDefaultAsync(t => t.ScopeId == scopeId && t.Key == key, ct)
                ?? throw new EntityNotFoundException(typeof(DocumentTemplate), key);
            db.DocumentTemplates.Remove(found);
            return found;
        }, ct, requiresNew: true);
        await AuditAsync(TemplateAuditTypes.DocumentDeleted, template, actor, ct);
    }

    /// <summary>A scope deleted for good: its own document templates go.</summary>
    public Task<int> ForgetScopeAsync(Guid scopeId, CancellationToken ct) =>
        templatesDb.RunAsync(db => db.DocumentTemplates.Where(t => t.ScopeId == scopeId).ExecuteDeleteAsync(ct), ct, requiresNew: true);

    /// <summary>
    /// A template as it would be with these changes, for the editor's preview: unsaved, checked the same way, and filled
    /// with its sample (or the data given).
    /// </summary>
    public async Task<(DocumentTemplate Template, JsonSchema? Schema)> DraftAsync(Guid? scopeId, string? key, DocumentTemplateInput input, CancellationToken ct)
    {
        DocumentTemplate draft = key is null ? new DocumentTemplate(Guid.Empty, scopeId, "preview", null) : Copy(await OwnAsync(scopeId, key, ct)
            ?? throw new EntityNotFoundException(typeof(DocumentTemplate), key));
        Apply(draft, input with { Html = input.Html ?? (key is null ? "" : null) }, creating: key is null);
        try
        {
            TemplateEngine.Parse(draft.Html);
        }
        catch (TemplateException ex)
        {
            throw new UserFriendlyException($"The HTML's Liquid doesn't parse: {ex.Message}");
        }

        return (draft, draft.DataSchema is { } schema ? BuildSchema(schema) : null);
    }

    /// <summary>The templates a person wrote or last changed, for a personal-data export.</summary>
    public Task<List<DocumentTemplate>> AuthoredByAsync(Guid accountId, CancellationToken ct) =>
        templatesDb.RunAsync(db => db.DocumentTemplates.AsNoTracking().Where(t => t.CreatedBy == accountId || t.UpdatedBy == accountId).ToListAsync(ct), ct);

    /// <summary>Checks data against a template's schema; the problems, at most three, or none.</summary>
    public static List<string> Fits(JsonSchema? schema, JsonNode? data)
    {
        if (schema is null)
        {
            return [];
        }

        EvaluationResults results = schema.Evaluate(JsonSerializer.SerializeToElement(data), new EvaluationOptions { OutputFormat = OutputFormat.List });
        return results.IsValid ? [] : [.. (results.Details ?? []).Where(d => d.Errors is { Count: > 0 })
            .SelectMany(d => d.Errors!.Select(e => $"{(d.InstanceLocation.ToString() is { Length: > 0 } at ? at : "/")}: {e.Value}")).Take(3)];
    }

    /// <summary>A template's schema, built on its own (no other schema's $id stands in for its references).</summary>
    public static JsonSchema BuildSchema(string json)
    {
        try
        {
            return JsonSchema.FromText(json, new BuildOptions { SchemaRegistry = new SchemaRegistry() });
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException or JsonSchemaException or RefResolutionException)
        {
            throw new UserFriendlyException($"The data's schema isn't a JSON Schema: {ex.Message}");
        }
    }

    /// <summary>JSON kept as text, or null when there's none or it isn't JSON.</summary>
    public static JsonNode? Parse(string? json)
    {
        if (json is null)
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(json);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>A template's name in a language: that one, else English, else its first.</summary>
    public static string Pick(IReadOnlyDictionary<string, string> names, string? language, string fallback) =>
        (language is not null ? names.GetValueOrDefault(language) : null) ?? names.GetValueOrDefault("en") ?? names.Values.FirstOrDefault() ?? fallback;

    private async Task CheckAsync(DocumentTemplate template, CancellationToken ct)
    {
        try
        {
            TemplateEngine.Parse(template.Html);
        }
        catch (TemplateException ex)
        {
            throw new UserFriendlyException($"The HTML's Liquid doesn't parse: {ex.Message}");
        }

        JsonSchema? schema = template.DataSchema is { } json ? BuildSchema(json) : null;
        JsonNode? sample = Parse(template.Sample);
        if (sample is not null && Fits(schema, sample) is { Count: > 0 } problems)
        {
            throw new UserFriendlyException($"The sample doesn't fit the schema: {string.Join("; ", problems)}.");
        }

        try
        {
            await renderer.HtmlAsync(template, sample, null, ct);
        }
        catch (TemplateException ex)
        {
            throw new UserFriendlyException($"The template doesn't render with its sample: {ex.Message}");
        }
    }

    private static void Apply(DocumentTemplate template, DocumentTemplateInput input, bool creating)
    {
        if (input.Names is not null || creating)
        {
            Dictionary<string, string> names = (input.Names ?? []).Where(n => !string.IsNullOrWhiteSpace(n.Key) && !string.IsNullOrWhiteSpace(n.Value))
                .ToDictionary(n => n.Key.Trim().ToLowerInvariant(), n => n.Value.Trim());
            if (names.Count == 0 || names.Any(n => n.Key.Length > 35 || n.Value.Length > 200))
            {
                throw new UserFriendlyException("A template needs a name (at most 200 characters), in one language or more.");
            }

            template.Names = names;
        }

        if (input.Description is not null)
        {
            template.Description = input.Description.Trim() is { Length: > 0 } text ? Cap(text, 2000, "The description") : null;
        }

        if (input.Language is not null)
        {
            template.Language = input.Language.Trim() is { Length: > 0 } language ? Cap(language.ToLowerInvariant(), 35, "The language") : null;
        }

        if (input.Html is not null)
        {
            template.Html = Cap(input.Html, MaxHtml, "The HTML");
            if (template.Html.Trim().Length == 0)
            {
                throw new UserFriendlyException("A template needs its HTML.");
            }
        }

        if (input.Css is not null)
        {
            // The CSS goes in the page's style element: it can't close it.
            template.Css = StyleEnd().IsMatch(input.Css) ? throw new UserFriendlyException("The CSS can't hold \"</style\".") : Cap(input.Css, MaxCss, "The CSS");
        }

        if (input.ClearDataSchema)
        {
            template.DataSchema = null;
        }
        else if (input.DataSchema is not null)
        {
            template.DataSchema = Cap(input.DataSchema.ToJsonString(), MaxJson, "The schema");
        }

        if (input.Sample is not null)
        {
            template.Sample = Cap(input.Sample.ToJsonString(), MaxJson, "The sample");
        }
    }

    private static string Cap(string text, int max, string what) =>
        text.Length <= max ? text : throw new UserFriendlyException($"{what} is at most {max:N0} characters.");

    /// <summary>A template's change, in the security log: what's in a document isn't, only which template changed.</summary>
    private Task AuditAsync(string type, DocumentTemplate template, Guid actor, CancellationToken ct) =>
        audit.WriteAsync(type, "DocumentTemplate", template.Id, template.Key, new { scope = template.ScopeId, by = actor }, ct);

    private Task<List<DocumentTemplate>> RowsAsync(Guid? scopeId, CancellationToken ct) =>
        templatesDb.RunAsync(db => db.DocumentTemplates.AsNoTracking().Where(t => t.ScopeId == null || (scopeId != null && t.ScopeId == scopeId)).ToListAsync(ct), ct);

    private Task<DocumentTemplate?> OwnAsync(Guid? scopeId, string key, CancellationToken ct) =>
        templatesDb.RunAsync(db => db.DocumentTemplates.AsNoTracking().FirstOrDefaultAsync(t => t.ScopeId == scopeId && t.Key == key, ct), ct);

    /// <summary>A scope's own, then the site's it has none of the same key for.</summary>
    private static IEnumerable<DocumentTemplate> Effective(List<DocumentTemplate> rows) =>
        rows.GroupBy(t => t.Key).Select(g => g.FirstOrDefault(t => t.ScopeId is not null) ?? g.First()).OrderBy(t => t.Key, StringComparer.Ordinal);

    private static DocumentTemplate Copy(DocumentTemplate t) => new(t.Id, t.ScopeId, t.Key, t.CreatedBy)
    {
        Names = new(t.Names), Description = t.Description, Language = t.Language, Html = t.Html, Css = t.Css, DataSchema = t.DataSchema, Sample = t.Sample,
    };

    private static DocumentTemplateDto Dto(DocumentTemplate t) => new(t.Id, t.Key, t.ScopeId is null ? SiteScope : OwnScope, t.Names, t.Description, t.Language,
        t.Html, t.Css, Parse(t.DataSchema), Parse(t.Sample), t.UpdatedAt);

    [GeneratedRegex(@"^[a-z][a-z0-9-]{1,59}$", RegexOptions.None, 1000)]
    private static partial Regex KeyPattern();

    [GeneratedRegex(@"</\s*style", RegexOptions.IgnoreCase, 1000)]
    private static partial Regex StyleEnd();
}

/// <summary>
/// Fills a template and makes its files. The template's Liquid sees <c>data</c> (the JSON given), the item it's for (by
/// <see cref="DocumentsOptions.ItemName"/>), <c>now</c> and the site's globals; every value is escaped as HTML. The page it
/// goes in lets nothing load or run (its Content-Security-Policy): no addresses, no scripts, pictures and fonts only as data.
/// </summary>
public sealed class DocumentRenderer(IOptions<DocumentsOptions> options, IHttpClientFactory http, ITemplateLanguages languages, ITemplateSite site,
    ILogger<DocumentRenderer> logger) : ITransientDependency
{
    public const string HttpClientName = "AbpTemplates.Gotenberg";

    /// <summary>The page's policy: its own inline styles, and pictures and fonts written into it; nothing else loads or runs.</summary>
    public const string PagePolicy = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:";

    /// <summary>Whether PDFs can be made here.</summary>
    public bool PdfAvailable => Uri.TryCreate(options.Value.Gotenberg.Url, UriKind.Absolute, out Uri? url) && url.Scheme is "http" or "https";

    /// <summary>The template filled with the data, for the item (the sample item when null), as a whole page.</summary>
    public async Task<string> HtmlAsync(DocumentTemplate template, JsonNode? data, IReadOnlyDictionary<string, object?>? item, CancellationToken ct)
    {
        TemplateLanguageSet set = await languages.SnapshotAsync(ct);
        TemplateLanguage language = set.Find(template.Language) ?? set.Default;
        CultureInfo culture = TemplateService.Culture(language.Code);
        TimeZoneInfo zone = TimeZoneInfo.TryFindSystemTimeZoneById(site.TimeZone, out TimeZoneInfo? found) ? found : TimeZoneInfo.Utc;
        Dictionary<string, object?> model = new(site.Globals(language.Code))
        {
            ["data"] = Plain(data),
            [options.Value.ItemName] = item ?? options.Value.SampleItem,
            ["now"] = DateTime.UtcNow,
        };
        string body = await TemplateEngine.RenderHtmlAsync(template.Html, model, zone, culture, (int)Math.Min(options.Value.MaxFileBytes, int.MaxValue / 2) / 2);
        return Page(template, body, language.Code, language.Direction);
    }

    /// <summary>The filled body in its page: the language and direction, the policy that lets nothing load or run, the name, the CSS.</summary>
    public static string Page(DocumentTemplate template, string body, string language, string direction)
    {
        string title = DocumentTemplateService.Pick(template.Names, language, template.Key);
        StringBuilder page = new();
        page.Append("<!doctype html>\n<html lang=\"").Append(TemplateEngine.HtmlValues.Encode(language)).Append("\" dir=\"")
            .Append(direction == "rtl" ? "rtl" : "ltr").Append("\">\n<head>\n<meta charset=\"utf-8\">\n")
            .Append("<meta http-equiv=\"Content-Security-Policy\" content=\"").Append(PagePolicy).Append("\">\n")
            .Append("<title>").Append(TemplateEngine.HtmlValues.Encode(title)).Append("</title>\n")
            .Append("<style>\n").Append(template.Css).Append("\n</style>\n</head>\n<body>\n").Append(body).Append("\n</body>\n</html>\n");
        return page.ToString();
    }

    /// <summary>The page in each format asked for, named after the file name given (its extension added).</summary>
    public async Task<List<DocumentFile>> FilesAsync(string page, string fileName, IReadOnlyCollection<string> formats, CancellationToken ct)
    {
        List<DocumentFile> files = [];
        foreach (string format in DocumentFormats.All.Where(formats.Contains))
        {
            files.Add(format == DocumentFormats.Pdf
                ? new DocumentFile(fileName + ".pdf", format, "application/pdf", await PdfAsync(page, ct))
                : new DocumentFile(fileName + ".html", format, "text/html; charset=utf-8", Encoding.UTF8.GetBytes(page)));
        }

        return files;
    }

    /// <summary>The page as a PDF, made by Gotenberg; its own CSS (<c>@page</c>) sizes it.</summary>
    public async Task<byte[]> PdfAsync(string page, CancellationToken ct)
    {
        if (!PdfAvailable)
        {
            throw new DocumentServiceException(
                $"PDFs need the document service, and this site has none set up ({DocumentsOptions.Section}:Gotenberg:Url). HTML works without it.");
        }

        GotenbergOptions gotenberg = options.Value.Gotenberg;
        using MultipartFormDataContent form = new();
        ByteArrayContent html = new(Encoding.UTF8.GetBytes(page));
        html.Headers.ContentType = new MediaTypeHeaderValue("text/html") { CharSet = "utf-8" };
        form.Add(html, "files", "index.html");
        form.Add(new StringContent("true"), "printBackground");
        form.Add(new StringContent("true"), "preferCssPageSize");
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(gotenberg.TimeoutSeconds, 5, 600)));
        HttpClient client = http.CreateClient(HttpClientName);
        try
        {
            using HttpResponseMessage response = await client.PostAsync(new Uri(new Uri(gotenberg.Url!.TrimEnd('/') + "/"), "forms/chromium/convert/html"), form, timeout.Token);
            if (!response.IsSuccessStatusCode)
            {
                string said = await response.Content.ReadAsStringAsync(timeout.Token);
                logger.LogWarning("The document service answered {Status}: {Said}", (int)response.StatusCode, said.Length > 500 ? said[..500] : said);
                throw new DocumentServiceException(response.StatusCode == HttpStatusCode.ServiceUnavailable
                    ? "The document service is busy: try again shortly."
                    : $"The document service couldn't make the PDF ({(int)response.StatusCode}).");
            }

            return await LimitedAsync(response, options.Value.MaxFileBytes, timeout.Token);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "The document service couldn't be reached at {Url}", gotenberg.Url);
            throw new DocumentServiceException("The document service couldn't be reached, or took too long.");
        }
    }

    private static async Task<byte[]> LimitedAsync(HttpResponseMessage response, long max, CancellationToken ct)
    {
        await using Stream stream = await response.Content.ReadAsStreamAsync(ct);
        using MemoryStream copy = new();
        byte[] buffer = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(buffer, ct)) > 0)
        {
            if (copy.Length + read > max)
            {
                throw new DocumentServiceException($"The PDF came to more than {max / (1024 * 1024)} MB.");
            }

            copy.Write(buffer, 0, read);
        }

        byte[] pdf = copy.ToArray();
        return pdf.Length >= 5 && pdf.AsSpan(0, 5).SequenceEqual("%PDF-"u8)
            ? pdf
            : throw new DocumentServiceException("The document service answered with something that isn't a PDF.");
    }

    /// <summary>JSON as the plain values templates take: objects as dictionaries, arrays as lists, numbers as decimals.</summary>
    public static object? Plain(JsonNode? node) => node switch
    {
        null => null,
        JsonObject o => o.ToDictionary(p => p.Key, p => Plain(p.Value)),
        JsonArray a => a.Select(Plain).ToList(),
        JsonValue v => v.GetValueKind() switch
        {
            JsonValueKind.String => v.GetValue<string>(),
            JsonValueKind.Number => v.TryGetValue(out decimal d) ? d : v.GetValue<double>(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null,
        },
        _ => null,
    };
}
