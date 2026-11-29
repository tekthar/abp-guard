using System.Text;
using AbpGuard.Controllers;
using Volo.Abp.Validation;

namespace AbpGuard.Tests;

/// <summary>A list's export (0.10.0): the reader's columns, headers and separator, checked as an unknown sort is.</summary>
public class ListExportTests
{
    private sealed record Row(string Name, string? Note);

    private static readonly List<GuardCsvColumn<Row>> Columns =
    [
        new("name", "Name", r => r.Name),
        new("note", "Note", r => r.Note),
    ];

    private static string Text(byte[] file) => Encoding.UTF8.GetString(file).TrimStart('﻿');

    [Fact]
    public void Every_column_in_the_lists_order_and_its_own_headers_unless_asked()
    {
        GuardCsvChoice<Row> choice = GuardCsv.Choose(Columns, new GuardExportInput());
        Assert.Equal("Name,Note\r\nSara,\"a,b\"\r\n", Text(GuardCsv.Write(choice, [new Row("Sara", "a,b")])));
    }

    [Fact]
    public void The_readers_columns_headers_and_separator()
    {
        GuardCsvChoice<Row> choice = GuardCsv.Choose(Columns, new GuardExportInput { Columns = ["note", "NAME"], Headers = ["ملاحظة", " "], Separator = "semicolon" });
        // A blank header is the column's own; a comma needs no quotes when the separator is a semicolon, a semicolon does.
        Assert.Equal("ملاحظة;Name\r\na,b;Sara\r\n\"x;y\";Omar\r\n", Text(GuardCsv.Write(choice, [new Row("Sara", "a,b"), new Row("Omar", "x;y")])));
    }

    [Fact]
    public void A_tab_separates_and_a_cell_that_starts_like_a_formula_stays_text()
    {
        GuardCsvChoice<Row> choice = GuardCsv.Choose(Columns, new GuardExportInput { Separator = "TAB", Headers = ["=cmd", "Note"] });
        Assert.Equal("'=cmd\tNote\r\n\"'\tx\"\t'-1\r\n", Text(GuardCsv.Write(choice, [new Row("\tx", "-1")])));
    }

    [Theory]
    [InlineData(new[] { "colour" }, null, null, "Columns")]
    [InlineData(new[] { "name", "Name" }, null, null, "Columns")]
    [InlineData(new[] { "name" }, new[] { "Name", "Note" }, null, "Headers")]
    [InlineData(null, null, "pipe", "Separator")]
    public void What_the_list_doesnt_take_is_a_validation_error(string[]? columns, string[]? headers, string? separator, string member)
    {
        AbpValidationException e = Assert.Throws<AbpValidationException>(() =>
            GuardCsv.Choose(Columns, new GuardExportInput { Columns = columns, Headers = headers, Separator = separator }));
        Assert.Contains(member, e.ValidationErrors.Single().MemberNames);
    }

    [Fact]
    public void A_header_too_long_is_refused()
    {
        string header = new('h', GuardCsv.MaxHeaderLength + 1);
        Assert.Throws<AbpValidationException>(() => GuardCsv.Choose(Columns, new GuardExportInput { Headers = [header, "Note"] }));
    }

    [Fact]
    public void The_security_log_keeps_the_columns_and_the_separators_name()
    {
        object audit = GuardCsv.Choose(Columns, new GuardExportInput { Columns = ["note"], Separator = "tab" }).Audit;
        Assert.Equal("""{"columns":["note"],"separator":"tab"}""", System.Text.Json.JsonSerializer.Serialize(audit));
    }
}
