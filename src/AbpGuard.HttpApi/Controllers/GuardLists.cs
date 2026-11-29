using System.ComponentModel.DataAnnotations;
using System.Text;
using Volo.Abp.Application.Dtos;
using Volo.Abp.Validation;

namespace AbpGuard.Controllers;

/// <summary>
/// A page of a list in ABP's shape (<c>totalCount</c>, <c>items</c>), and, when the list is grouped (0.9.0), every
/// group's total under the same filters, across pages: the rows come sorted by the group first, so a screen draws a
/// header where the group changes and the count beside it is true.
/// </summary>
public class GuardPagedResultDto<T> : PagedResultDto<T>
{
    public GuardPagedResultDto()
    {
    }

    public GuardPagedResultDto(long totalCount, IReadOnlyList<T> items, List<ListGroupDto>? groups) : base(totalCount, items) => Groups = groups;

    /// <summary>The groups in the list's order, with how many rows each has; null when the list isn't grouped.</summary>
    public List<ListGroupDto>? Groups { get; set; }
}

/// <summary>One group of a grouped list: its key (a status, a directory's id, a kind), its name, and how many rows it has.</summary>
public sealed record ListGroupDto(string Key, string Label, int Count);

/// <summary>
/// How a list's export is written (0.10.0): which columns, by the list's ids and in their order (every column when none
/// is given); each one's header, in the same order, so the file reads in the reader's language (the list's English
/// names when none is given); and the separator, <c>comma</c> (the default), <c>semicolon</c> or <c>tab</c>. Repeated
/// parameters: <c>columns=username&amp;columns=email&amp;headers=Username&amp;headers=Email</c>.
/// </summary>
public sealed class GuardExportInput
{
    public string[]? Columns { get; set; }

    public string[]? Headers { get; set; }

    public string? Separator { get; set; }
}

/// <summary>One column a list's export can hold: its id (the list's column), its English header, and its cell.</summary>
public sealed record GuardCsvColumn<T>(string Id, string Header, Func<T, string?> Value);

/// <summary>An export's choice, checked: the columns in order, their headers, and the separator.</summary>
public sealed record GuardCsvChoice<T>(IReadOnlyList<GuardCsvColumn<T>> Columns, IReadOnlyList<string> Headers, char Separator)
{
    /// <summary>The choice as the security log keeps it: the columns' ids and the separator's name.</summary>
    public object Audit => new { columns = Columns.Select(c => c.Id).ToArray(), separator = Separator switch { ';' => "semicolon", '\t' => "tab", _ => "comma" } };
}

/// <summary>
/// A list as CSV (0.9.0): UTF-8 with a byte-order mark, so spreadsheet programs read every language, and every cell
/// that starts like a formula (<c>=</c>, <c>+</c>, <c>-</c>, <c>@</c>, a tab or a carriage return) behind a <c>'</c>, so none
/// runs as one. From 0.10.0 the reader picks the columns, their headers and the separator (<see cref="GuardExportInput"/>).
/// </summary>
public static class GuardCsv
{
    /// <summary>The most rows an export holds.</summary>
    public const int MaxRows = 100_000;

    /// <summary>The longest header a reader may give a column.</summary>
    public const int MaxHeaderLength = 200;

    /// <summary>
    /// The columns, headers and separator an export asked for, out of the list's columns. A column the list doesn't have,
    /// one asked twice, headers that don't pair with the columns, a header too long, or another separator is a validation
    /// error (400), as an unknown sort is; a blank header is the column's own.
    /// </summary>
    public static GuardCsvChoice<T> Choose<T>(IReadOnlyList<GuardCsvColumn<T>> list, GuardExportInput? input)
    {
        string allowed = string.Join(", ", list.Select(c => c.Id));
        string[] ids = input?.Columns is { Length: > 0 } asked ? asked.Select(c => c.Trim()).ToArray() : list.Select(c => c.Id).ToArray();
        List<GuardCsvColumn<T>> columns = [];
        foreach (string id in ids)
        {
            GuardCsvColumn<T> column = list.FirstOrDefault(c => c.Id.Equals(id, StringComparison.OrdinalIgnoreCase))
                ?? throw Invalid($"Export the columns {allowed}.", $"\"{id}\" isn't a column this list exports: {allowed}.", nameof(GuardExportInput.Columns));
            if (columns.Contains(column))
            {
                throw Invalid("Ask for each column once.", $"\"{id}\" is asked twice.", nameof(GuardExportInput.Columns));
            }

            columns.Add(column);
        }

        string[]? given = input?.Headers is { Length: > 0 } h ? h : null;
        if (given is not null && given.Length != columns.Count)
        {
            throw Invalid("Give a header for each column, in the columns' order.",
                $"{given.Length} headers for {columns.Count} columns.", nameof(GuardExportInput.Headers));
        }

        if (given?.FirstOrDefault(x => x is { Length: > MaxHeaderLength }) is { } tooLong)
        {
            throw Invalid($"A header has at most {MaxHeaderLength} characters.", $"A header of {tooLong.Length} characters.", nameof(GuardExportInput.Headers));
        }

        char separator = input?.Separator?.Trim().ToLowerInvariant() switch
        {
            null or "" or "comma" => ',',
            "semicolon" => ';',
            "tab" => '\t',
            _ => throw Invalid("Separate the cells by comma, semicolon or tab.", $"\"{input!.Separator}\" isn't a separator.", nameof(GuardExportInput.Separator)),
        };

        List<string> headers = columns.Select((c, i) => string.IsNullOrWhiteSpace(given?[i]) ? c.Header : given[i].Trim()).ToList();
        return new GuardCsvChoice<T>(columns, headers, separator);
    }

    /// <summary>The rows as a file, in the choice's columns, headers and separator.</summary>
    public static byte[] Write<T>(GuardCsvChoice<T> choice, IEnumerable<T> rows) =>
        Write(choice.Headers, rows.Select(r => (IReadOnlyList<string?>)choice.Columns.Select(c => c.Value(r)).ToList()), choice.Separator);

    public static byte[] Write(IReadOnlyList<string> header, IEnumerable<IReadOnlyList<string?>> rows, char separator = ',')
    {
        StringBuilder csv = new();
        Line(csv, header, separator);
        foreach (IReadOnlyList<string?> row in rows)
        {
            Line(csv, row, separator);
        }

        return [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(csv.ToString())];
    }

    /// <summary>
    /// A cell as CSV: quoted when it holds the separator, a quote or a line break; behind a <c>'</c> when it starts like a
    /// formula.
    /// </summary>
    public static string Cell(string? value, char separator = ',')
    {
        string text = value ?? "";
        if (text.Length > 0 && text[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
        {
            text = "'" + text;
        }

        return text.IndexOfAny([separator, '"', '\n', '\r']) >= 0 ? "\"" + text.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : text;
    }

    /// <summary>A time as people and spreadsheets read it: UTC, to the second.</summary>
    public static string? Time(DateTime? at) => at?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);

    private static void Line(StringBuilder csv, IReadOnlyList<string?> cells, char separator)
    {
        for (int i = 0; i < cells.Count; i++)
        {
            if (i > 0)
            {
                csv.Append(separator);
            }

            csv.Append(Cell(cells[i], separator));
        }

        csv.Append("\r\n");
    }

    private static AbpValidationException Invalid(string message, string detail, string member) =>
        new(message, [new ValidationResult(detail, [member])]);
}
