using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AbpTemplates;

/// <summary>A language the site has: its code and its direction (<c>ltr</c> or <c>rtl</c>).</summary>
public sealed record TemplateLanguage(string Code, string Direction);

/// <summary>
/// The site's languages as templates read them: the ones it has, its default, and the order a text is looked for in a
/// language: the language, then the nearest it falls back to, then the default.
/// </summary>
public sealed class TemplateLanguageSet
{
    private readonly Func<string, IReadOnlyList<string>>? _chain;

    public TemplateLanguageSet(IReadOnlyList<TemplateLanguage> all, string defaultCode, Func<string, IReadOnlyList<string>>? chain = null)
    {
        All = all.Count > 0 ? all : [new TemplateLanguage(defaultCode, TemplateLanguages.DirectionOf(defaultCode))];
        Default = Find(defaultCode) ?? All[0];
        _chain = chain;
    }

    public IReadOnlyList<TemplateLanguage> All { get; }

    public TemplateLanguage Default { get; }

    public TemplateLanguage? Find(string? code) => code is null ? null : All.FirstOrDefault(l => string.Equals(l.Code, code, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Where a text in <paramref name="code"/> is looked for, in order. The default: the language, the language without
    /// its region (<c>ar</c> for <c>ar-SA</c>), then the site's default.
    /// </summary>
    public IReadOnlyList<string> ChainFor(string? code)
    {
        if (code is { Length: > 0 } && _chain is not null)
        {
            return [.. _chain(code).Append(Default.Code).Distinct(StringComparer.OrdinalIgnoreCase)];
        }

        List<string> chain = [];
        if (code is { Length: > 0 })
        {
            chain.Add(code);
            if (code.IndexOf('-', StringComparison.Ordinal) is > 0 and var dash)
            {
                chain.Add(code[..dash]);
            }
        }

        chain.Add(Default.Code);
        return [.. chain.Distinct(StringComparer.OrdinalIgnoreCase)];
    }
}

/// <summary>The site's languages. The default reads <see cref="AbpTemplatesOptions.Languages"/>.</summary>
public interface ITemplateLanguages
{
    Task<TemplateLanguageSet> SnapshotAsync(CancellationToken cancellationToken);
}

/// <summary>
/// What the site adds to every template: its time zone for readers with none, and values every template may use in a
/// language (the product's name, say), with what each holds. The default: <see cref="AbpTemplatesOptions.TimeZone"/>, and none.
/// </summary>
public interface ITemplateSite
{
    string TimeZone { get; }

    /// <summary>The values every template gets in this language; a template's own model wins on a name.</summary>
    IReadOnlyDictionary<string, object?> Globals(string language) => new Dictionary<string, object?>();

    /// <summary>What each global holds, by language, for the variables admins see.</summary>
    IReadOnlyList<TemplateVariable> GlobalVariables => [];
}

/// <summary>The application's security audit: a document template made, changed or deleted. The default logs it.</summary>
public interface ITemplateAudit
{
    Task WriteAsync(string type, string targetType, Guid? targetId, string targetName, object? details, CancellationToken cancellationToken);
}

/// <summary>Audit types.</summary>
public static class TemplateAuditTypes
{
    public const string MessageSaved = "template.saved";
    public const string DocumentCreated = "document-template.created";
    public const string DocumentChanged = "document-template.changed";
    public const string DocumentDeleted = "document-template.deleted";
}

public static class TemplateLanguages
{
    private static readonly HashSet<string> RightToLeft = new(StringComparer.OrdinalIgnoreCase) { "ar", "he", "fa", "ur", "ps", "sd", "ug", "yi", "dv", "ckb" };

    /// <summary>A language's direction by its code, for a site that doesn't say: right-to-left for the scripts that are.</summary>
    public static string DirectionOf(string code) => RightToLeft.Contains(code.Split('-')[0]) ? "rtl" : "ltr";
}

internal sealed class OptionsTemplateLanguages(IOptions<AbpTemplatesOptions> options) : ITemplateLanguages
{
    public Task<TemplateLanguageSet> SnapshotAsync(CancellationToken cancellationToken)
    {
        List<string> codes = [.. options.Value.Languages.Where(c => !string.IsNullOrWhiteSpace(c)).Select(c => c.Trim()).Distinct(StringComparer.OrdinalIgnoreCase)];
        if (codes.Count == 0)
        {
            codes.Add(options.Value.SourceLanguage);
        }

        return Task.FromResult(new TemplateLanguageSet([.. codes.Select(c => new TemplateLanguage(c, TemplateLanguages.DirectionOf(c)))], codes[0]));
    }
}

internal sealed class OptionsTemplateSite(IOptions<AbpTemplatesOptions> options) : ITemplateSite
{
    public string TimeZone => options.Value.TimeZone;
}

internal sealed class LoggedTemplateAudit(ILogger<LoggedTemplateAudit> logger) : ITemplateAudit
{
    public Task WriteAsync(string type, string targetType, Guid? targetId, string targetName, object? details, CancellationToken cancellationToken)
    {
        logger.LogInformation("{Type}: {TargetType} {TargetName} ({TargetId})", type, targetType, targetName, targetId);
        return Task.CompletedTask;
    }
}
