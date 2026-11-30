using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using Fluid;
using Markdig;
using Microsoft.Extensions.FileProviders;

namespace AbpTemplates;

/// <summary>A template that doesn't parse, or that went over its limits (steps, size) while rendering; the message says where.</summary>
public sealed class TemplateException(string message) : Exception(message);

/// <summary>
/// Liquid templates, sandboxed: no file access (include and render find nothing), no reflection over .NET objects
/// (models are plain values: text, numbers, dates, booleans, and lists and dictionaries of them), a cap on steps and
/// recursion so a loop can't run away, and a cap on output. Bodies are Markdown: values are escaped for Markdown as
/// they're written, so a value can't change the message's structure, and Markdown becomes HTML with raw HTML turned off.
/// </summary>
public static partial class TemplateEngine
{
    public const int MaxSteps = 50_000;
    public const int MaxRecursion = 10;
    public const int MaxOutput = 256 * 1024;
    public const int MaxSource = 50_000;

    private const int RegexTimeout = 1000;

    private static readonly FluidParser Parser = new();

    private static readonly MarkdownPipeline Pipeline = new MarkdownPipelineBuilder()
        .UsePipeTables().UseAutoLinks().UseEmphasisExtras().DisableHtml().Build();

    /// <summary>Escapes markup, and writes every language's letters as they are (Arabic stays Arabic, not character codes).</summary>
    public static readonly HtmlEncoder HtmlValues = HtmlEncoder.Create(System.Text.Unicode.UnicodeRanges.All);

    /// <summary>Parses a template; the error says where it's wrong.</summary>
    public static IFluidTemplate Parse(string source)
    {
        if (source.Length > MaxSource)
        {
            throw new TemplateException($"A template is at most {MaxSource} characters.");
        }

        return Parser.TryParse(source, out IFluidTemplate? template, out string? error)
            ? template
            : throw new TemplateException(error ?? "The template doesn't parse.");
    }

    /// <summary>
    /// Renders a template with a model of plain values. <paramref name="markdown"/> escapes values for Markdown (bodies);
    /// otherwise values are written as they are (subjects). Dates show in the zone and culture given.
    /// </summary>
    public static Task<string> RenderAsync(string source, IReadOnlyDictionary<string, object?> model, TimeZoneInfo zone, CultureInfo culture, bool markdown) =>
        RenderAsync(source, model, zone, culture, markdown ? MarkdownEncoder.Instance : NullEncoder.Default, MaxOutput);

    /// <summary>
    /// Renders HTML (a document): every value is escaped as HTML, and the <c>raw</c> filter writes escaped too, so data
    /// can't add markup; the template's own markup is its author's.
    /// </summary>
    public static Task<string> RenderHtmlAsync(string source, IReadOnlyDictionary<string, object?> model, TimeZoneInfo zone, CultureInfo culture, int maxOutput) =>
        RenderAsync(source, model, zone, culture, HtmlValues, maxOutput);

    private static async Task<string> RenderAsync(string source, IReadOnlyDictionary<string, object?> model, TimeZoneInfo zone, CultureInfo culture, TextEncoder encoder,
        int maxOutput)
    {
        IFluidTemplate template = Parse(source);
        TemplateOptions options = new()
        {
            FileProvider = new NullFileProvider(),
            MaxSteps = MaxSteps,
            MaxRecursion = MaxRecursion,
            TimeZone = zone,
            CultureInfo = culture,
            StrictFilters = true,
        };
        // Moments show in the reader's time zone: a date filter writes the time it's given.
        options.ValueConverters.Add(value => value is DateTime moment
            ? TimeZoneInfo.ConvertTime(new DateTimeOffset(moment.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(moment, DateTimeKind.Utc) : moment), zone)
            : null);
        if (encoder is HtmlEncoder)
        {
            // "raw" would write a value as markup: here it's one more value, escaped like the rest.
            options.Filters.AddFilter("raw", (input, _, _) => new ValueTask<Fluid.Values.FluidValue>(Fluid.Values.StringValue.Create(input.ToStringValue())));
        }

        TemplateContext context = new(options);
        foreach ((string name, object? value) in model)
        {
            context.SetValue(name, value);
        }

        LimitedWriter writer = new(maxOutput);
        try
        {
            await template.RenderAsync(writer, encoder, context);
        }
        catch (Exception ex) when (ex is not (TemplateException or OutOfMemoryException or OperationCanceledException))
        {
            // Over the step or recursion limit, a filter given the wrong values, and the like: the template's fault.
            throw new TemplateException(ex.Message);
        }

        return writer.ToString();
    }

    /// <summary>Markdown as the HTML part of a mail: a plain look in a few inline styles, in the language's direction.</summary>
    public static string Html(string markdown, string direction)
    {
        string body = Markdown.ToHtml(markdown, Pipeline);
        body = body.Replace("<table>", "<table cellpadding=\"6\" style=\"border-collapse:collapse;border:1px solid #d9d9d9\">", StringComparison.Ordinal)
            .Replace("<th>", "<th style=\"border:1px solid #d9d9d9;background:#f4f4f4;text-align:start\">", StringComparison.Ordinal)
            .Replace("<td>", "<td style=\"border:1px solid #d9d9d9\">", StringComparison.Ordinal);
        return $"<div dir=\"{(direction == "rtl" ? "rtl" : "ltr")}\" style=\"font-family:system-ui,-apple-system,'Segoe UI',sans-serif;font-size:14px;line-height:1.5;color:#1a1a1a\">{body}</div>";
    }

    /// <summary>Markdown as the plain-text part: escapes undone, links as "text (address)", emphasis marks dropped.</summary>
    public static string Text(string markdown)
    {
        string text = Link().Replace(markdown, m => m.Groups[1].Value == m.Groups[2].Value ? m.Groups[2].Value : $"{m.Groups[1].Value} ({m.Groups[2].Value})");
        text = Emphasis().Replace(text, "$2");
        text = Escape().Replace(text, "$1");
        return text.Trim() + "\n";
    }

    // Links and emphasis the template wrote; escaped ones (from values) are text and stay as they are.
    [GeneratedRegex(@"(?<!\\)\[((?:[^\]\\]|\\.)*)\]\(([^)\s]*)\)", RegexOptions.None, RegexTimeout)]
    private static partial Regex Link();

    [GeneratedRegex(@"(?<!\\)(\*\*|__)(.+?)(?<!\\)\1", RegexOptions.None, RegexTimeout)]
    private static partial Regex Emphasis();

    [GeneratedRegex(@"\\([\\`*_\[\]<>|#!~{}()+\-.])", RegexOptions.None, RegexTimeout)]
    private static partial Regex Escape();

    /// <summary>Output past its cap stops the render.</summary>
    private sealed class LimitedWriter(int max) : StringWriter(CultureInfo.InvariantCulture)
    {
        public override void Write(char value)
        {
            Check(1);
            base.Write(value);
        }

        public override void Write(string? value)
        {
            Check(value?.Length ?? 0);
            base.Write(value);
        }

        public override void Write(char[] buffer, int index, int count)
        {
            Check(count);
            base.Write(buffer, index, count);
        }

        public override void Write(ReadOnlySpan<char> buffer)
        {
            Check(buffer.Length);
            base.Write(buffer);
        }

        private void Check(int more)
        {
            if (GetStringBuilder().Length + more > max)
            {
                throw new TemplateException($"The template wrote more than {max / 1024} KB.");
            }
        }
    }
}

/// <summary>
/// Escapes values written into a Markdown body: punctuation that Markdown reads as structure gets a backslash (CommonMark
/// allows it before any ASCII punctuation, link addresses included), and line breaks become spaces so a value can't start
/// a heading, a list or a table row.
/// </summary>
public sealed class MarkdownEncoder : TextEncoder
{
    public static readonly MarkdownEncoder Instance = new();

    private const string Special = "\\`*_[]<>|#!~{}";

    public override int MaxOutputCharactersPerInputCharacter => 2;

    public override bool WillEncode(int unicodeScalar) => unicodeScalar is '\n' or '\r' || (unicodeScalar < 128 && Special.Contains((char)unicodeScalar));

#pragma warning disable S6640 // TextEncoder's API is unsafe (pointers); the loops stay within the lengths it passes
    public override unsafe int FindFirstCharacterToEncode(char* text, int textLength)
    {
        for (int i = 0; i < textLength; i++)
        {
            if (WillEncode(text[i]))
            {
                return i;
            }
        }

        return -1;
    }

    public override unsafe bool TryEncodeUnicodeScalar(int unicodeScalar, char* buffer, int bufferLength, out int numberOfCharactersWritten)
    {
        if (unicodeScalar is '\n' or '\r')
        {
            if (bufferLength < 1)
            {
                numberOfCharactersWritten = 0;
                return false;
            }

            buffer[0] = ' ';
            numberOfCharactersWritten = 1;
            return true;
        }

        if (!WillEncode(unicodeScalar))
        {
            // Not ours to change (Rune-sized characters included): write it as it is.
            Span<char> chars = stackalloc char[2];
            int length = new Rune(unicodeScalar).EncodeToUtf16(chars);
            if (bufferLength < length)
            {
                numberOfCharactersWritten = 0;
                return false;
            }

            for (int i = 0; i < length; i++)
            {
                buffer[i] = chars[i];
            }

            numberOfCharactersWritten = length;
            return true;
        }

        if (bufferLength < 2)
        {
            numberOfCharactersWritten = 0;
            return false;
        }

        buffer[0] = '\\';
        buffer[1] = (char)unicodeScalar;
        numberOfCharactersWritten = 2;
        return true;
    }
#pragma warning restore S6640
}
