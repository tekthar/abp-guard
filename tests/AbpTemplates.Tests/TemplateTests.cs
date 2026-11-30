using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using AbpNotify;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Volo.Abp;

namespace AbpTemplates.Tests;

/// <summary>The engine: sandboxed Liquid over Markdown whose values can't change its structure, and HTML whose values can't add markup.</summary>
public class EngineTests
{
    private static readonly TimeZoneInfo Utc = TimeZoneInfo.Utc;

    [Fact]
    public async Task A_value_cant_change_a_bodys_structure()
    {
        string markdown = await TemplateEngine.RenderAsync("Hi {{ name }}", new Dictionary<string, object?> { ["name"] = "# Boss\n* [click](https://x.example)" },
            Utc, CultureInfo.InvariantCulture, markdown: true);
        string html = TemplateEngine.Html(markdown, "ltr");
        Assert.DoesNotContain("<h1>", html);
        Assert.DoesNotContain("<li>", html);
        // A link of its own making stays text; a bare address in it is linked as itself, as plain mail would.
        Assert.DoesNotContain(">click</a>", html);
        Assert.Contains("[click](<a href=\"https://x.example\">https://x.example</a>)", html);
        Assert.Contains("[click](https://x.example)", TemplateEngine.Text(markdown));
    }

    [Fact]
    public async Task A_documents_values_are_text_and_raw_is_too()
    {
        string html = await TemplateEngine.RenderHtmlAsync("<p>{{ v }}</p><p>{{ v | raw }}</p>", new Dictionary<string, object?> { ["v"] = "<script>x</script>" },
            Utc, CultureInfo.InvariantCulture, 10_000);
        Assert.DoesNotContain("<script>", html);
        Assert.Equal(2, html.Split("&lt;script&gt;").Length - 1);
    }

    [Fact]
    public async Task A_runaway_loop_and_too_much_output_are_the_templates_fault()
    {
        await Assert.ThrowsAsync<TemplateException>(() => TemplateEngine.RenderAsync("{% for i in (1..1000000) %}x{% endfor %}", new Dictionary<string, object?>(),
            Utc, CultureInfo.InvariantCulture, markdown: false));
        await Assert.ThrowsAsync<TemplateException>(() => TemplateEngine.RenderHtmlAsync("{% for i in (1..2000) %}0123456789{% endfor %}", new Dictionary<string, object?>(),
            Utc, CultureInfo.InvariantCulture, 1000));
        Assert.Contains("{%", Assert.Throws<TemplateException>(() => TemplateEngine.Parse("{% if %}")).Message.Length > 0 ? "{%" : "");
    }

    [Theory]
    [InlineData("ar-SA", new[] { "ar-SA", "ar", "en" })]
    [InlineData("fr", new[] { "fr", "en" })]
    [InlineData(null, new[] { "en" })]
    public void A_text_is_looked_for_in_the_language_then_without_its_region_then_the_default(string? code, string[] chain)
    {
        TemplateLanguageSet set = new([new TemplateLanguage("en", "ltr"), new TemplateLanguage("ar", "rtl")], "en");
        Assert.Equal(chain, set.ChainFor(code));
    }
}

/// <summary>Templates in the application: the built-in texts, the site's and a scope's, checked before they're saved.</summary>
public class TemplateServiceTests
{
    private static readonly Dictionary<string, string?> TwoLanguages = new() { ["Templates:Languages:0"] = "en", ["Templates:Languages:1"] = "ar" };

    private static readonly Dictionary<string, object?> Sara = new() { ["name"] = "Sara", ["joined"] = new DateTime(2026, 11, 30, 21, 30, 0, DateTimeKind.Utc) };

    [Fact]
    public async Task A_reader_gets_their_language_or_the_nearest_with_the_sites_globals_and_their_time()
    {
        await using TemplatesApp app = await TemplatesApp.StartAsync<TemplatesHost>(TwoLanguages);
        TemplateService templates = app.Get<TemplateService>();

        RenderedTemplate en = await templates.RenderAsync(Definitions.Welcome.Key, null, "en-GB", null, Sara);
        Assert.Equal(("en", "ltr", "Welcome to The Product, Sara"), (en.Language, en.Direction, en.Subject));
        // The site's time zone (Riyadh, UTC+3) for a reader who has none.
        Assert.Contains("2026-12-01 00:30", en.Text);
        Assert.Contains("<strong>Sara</strong>", en.Html);

        RenderedTemplate ar = await templates.RenderAsync(Definitions.Welcome.Key, null, "ar-SA", "UTC", Sara);
        Assert.Equal(("ar", "rtl", "مرحبًا بك في المنتج"), (ar.Language, ar.Direction, ar.Subject));
        Assert.Contains("dir=\"rtl\"", ar.Html);

        Assert.Equal("en", (await templates.RenderAsync(Definitions.Welcome.Key, null, "fr", null, Sara)).Language);
        Assert.Contains("no template", (await Assert.ThrowsAsync<TemplateException>(() => templates.RenderAsync("nope", null, "en", null, Sara))).Message);
    }

    [Fact]
    public async Task The_sites_words_replace_the_built_in_and_a_scopes_replace_the_sites_there_only()
    {
        await using TemplatesApp app = await TemplatesApp.StartAsync<TemplatesHost>(TwoLanguages);
        TemplateService templates = app.Get<TemplateService>();
        Guid desk = Guid.NewGuid(), other = Guid.NewGuid(), admin = Guid.NewGuid();

        await templates.SaveAsync(Definitions.Welcome.Key, new MessageTemplateTextsInput(new() { ["en"] = new("Hi {{ name }}", "The site's welcome.") }), admin, default);
        await templates.SaveScopeAsync(desk, Definitions.Welcome.Key, new() { ["en"] = new("Desk: hi {{ name }}", "The desk's welcome.") }, admin, default);

        Assert.Equal("Desk: hi Sara", (await templates.RenderAsync(Definitions.Welcome.Key, desk, "en", null, Sara)).Subject);
        Assert.Equal("Hi Sara", (await templates.RenderAsync(Definitions.Welcome.Key, other, "en", null, Sara)).Subject);
        // A language the site's text hasn't comes from the built-in.
        Assert.Equal("ar", (await templates.RenderAsync(Definitions.Welcome.Key, desk, "ar", null, Sara)).Language);

        MessageTemplateDto seen = await templates.GetScopeAsync(desk, Definitions.Welcome.Key, default);
        Assert.Equal("The desk's welcome.", seen.Scope!["en"].Body);
        Assert.Equal("The site's welcome.", seen.Site["en"].Body);
        Assert.Contains(seen.Variables, v => v.Name == "product");

        List<MessageTemplateSummaryDto> list = await templates.ListAsync(default);
        Assert.True(list.Single(t => t.Key == Definitions.Welcome.Key).Overridden);
        Assert.False(list.Single(t => t.Key == Definitions.Chat.Key).Overridden);

        // Back to the site's, then the built-in.
        await templates.SaveScopeAsync(desk, Definitions.Welcome.Key, [], admin, default);
        Assert.Equal("Hi Sara", (await templates.RenderAsync(Definitions.Welcome.Key, desk, "en", null, Sara)).Subject);
        await templates.SaveAsync(Definitions.Welcome.Key, new MessageTemplateTextsInput([]), admin, default);
        Assert.Equal("Welcome to The Product, Sara", (await templates.RenderAsync(Definitions.Welcome.Key, desk, "en", null, Sara)).Subject);

        // The scope's column is the application's own (ProjectId), in its schema.
        await templates.SaveScopeAsync(desk, Definitions.Welcome.Key, new() { ["en"] = new("x", "y") }, admin, default);
        int rows = await app.RunAsync(db => db.Database.SqlQueryRaw<int>("SELECT count(*)::int AS \"Value\" FROM words.message_templates WHERE \"ProjectId\" IS NOT NULL").SingleAsync());
        Assert.Equal(1, rows);
        Assert.Equal(1, await templates.ForgetScopeAsync(desk, default));
    }

    [Fact]
    public async Task A_broken_text_is_refused_before_anyone_gets_it_with_why()
    {
        await using TemplatesApp app = await TemplatesApp.StartAsync<TemplatesHost>(TwoLanguages);
        TemplateService templates = app.Get<TemplateService>();
        Guid admin = Guid.NewGuid();

        UserFriendlyException refused = await Assert.ThrowsAsync<UserFriendlyException>(() => templates.SaveAsync(Definitions.Welcome.Key,
            new MessageTemplateTextsInput(new()
            {
                ["fr"] = new("Salut", "x"),
                ["en"] = new(" ", "Hello"),
                ["ar"] = new("مرحبًا", "{% if %}"),
            }), admin, default));
        Assert.Contains("'fr' isn't one of the site's languages", refused.Message);
        Assert.Contains("en: a mail needs a subject", refused.Message);
        Assert.Contains("ar:", refused.Message);
        Assert.Empty(await app.RunAsync(db => db.MessageTemplates.ToListAsync()));

        // A message has no subject, and needs none.
        Assert.Empty(await templates.CheckAsync(Definitions.Chat.Key, new() { ["en"] = new(null, "{{ name }} waved") }, default));

        RenderedTemplate preview = await templates.PreviewAsync(Definitions.Welcome.Key, new MessageTemplatePreviewInput("en", new() { ["en"] = new("P {{ name }}", "B") }, null),
            default);
        Assert.Equal("P Sara", preview.Subject);
    }
}

/// <summary>Document templates: checked when saved, filled in a page that loads and runs nothing, made into PDFs by Gotenberg.</summary>
public class DocumentTests
{
    private static readonly Dictionary<string, string?> Pdfs = new()
    {
        ["Templates:Languages:0"] = "en", ["Templates:Languages:1"] = "ar", ["Templates:Documents:Gotenberg:Url"] = "http://gotenberg.test:3000",
        ["Templates:Documents:ItemName"] = "record",
    };

    private const string Schema = """{"type":"object","required":["total"],"properties":{"total":{"type":"number"}}}""";

    [Fact]
    public async Task A_template_is_checked_filled_in_a_closed_page_and_made_into_a_pdf()
    {
        await using TemplatesApp app = await TemplatesApp.StartAsync<TemplatesHost>(Pdfs);
        DocumentTemplateService templates = app.Get<DocumentTemplateService>();
        DocumentRenderer renderer = app.Get<DocumentRenderer>();
        Guid admin = Guid.NewGuid();

        UserFriendlyException misfit = await Assert.ThrowsAsync<UserFriendlyException>(() => templates.CreateAsync(null, new DocumentTemplateInput("invoice",
            new() { ["en"] = "Invoice" }, Html: "<p>{{ data.total }}</p>", DataSchema: JsonNode.Parse(Schema), Sample: JsonNode.Parse("""{"total":"lots"}""")), admin, default));
        Assert.Contains("doesn't fit the schema", misfit.Message);
        Assert.Contains("</style", (await Assert.ThrowsAsync<UserFriendlyException>(() => templates.CreateAsync(null, new DocumentTemplateInput("invoice",
            new() { ["en"] = "Invoice" }, Html: "<p>x</p>", Css: "p{}</style><script>"), admin, default))).Message);

        DocumentTemplateDto made = await templates.CreateAsync(null, new DocumentTemplateInput("invoice", new() { ["en"] = "Invoice", ["ar"] = "فاتورة" }, Language: "ar",
            Html: "<h1>{{ record.key }}</h1><p>{{ data.total }} {{ data.note | raw }}</p>", Css: "@page { size: A4 }", DataSchema: JsonNode.Parse(Schema),
            Sample: JsonNode.Parse("""{"total":12}""")), admin, default);
        Assert.Equal("site", made.Scope);

        UsableTemplate usable = (await templates.FindAsync(Guid.NewGuid(), "invoice", default))!;
        string page = await renderer.HtmlAsync(usable.Template, JsonNode.Parse("""{"total":7,"note":"<img src=x>"}"""),
            new Dictionary<string, object?> { ["key"] = "ACME-9" }, default);
        Assert.Contains("<html lang=\"ar\" dir=\"rtl\">", page);
        Assert.Contains(DocumentRenderer.PagePolicy, page);
        Assert.Contains("<title>فاتورة</title>", page);
        Assert.Contains("<h1>ACME-9</h1>", page);
        Assert.Contains("&lt;img src=x&gt;", page);

        byte[] pdf = await renderer.PdfAsync(page, default);
        Assert.StartsWith("%PDF-", System.Text.Encoding.ASCII.GetString(pdf));
        Assert.Equal(page, app.Get<FakeGotenberg>().Pages.Last());

        app.Get<FakeGotenberg>().Answer = HttpStatusCode.ServiceUnavailable;
        Assert.Contains("busy", (await Assert.ThrowsAsync<DocumentServiceException>(() => renderer.PdfAsync(page, default))).Message);
    }

    [Fact]
    public async Task A_scopes_own_wins_on_its_key_and_pdfs_need_the_service()
    {
        await using TemplatesApp app = await TemplatesApp.StartAsync<TemplatesHost>();
        DocumentTemplateService templates = app.Get<DocumentTemplateService>();
        Guid desk = Guid.NewGuid(), admin = Guid.NewGuid();
        await templates.CreateAsync(null, new DocumentTemplateInput("letter", new() { ["en"] = "Letter" }, Html: "<p>site</p>"), admin, default);
        await templates.CreateAsync(desk, new DocumentTemplateInput("letter", new() { ["en"] = "Desk letter" }, Html: "<p>desk</p>"), admin, default);

        Assert.Equal("<p>desk</p>", (await templates.FindAsync(desk, "letter", default))!.Template.Html);
        Assert.Equal("<p>site</p>", (await templates.FindAsync(Guid.NewGuid(), "letter", default))!.Template.Html);
        Assert.Equal(["scope", "site"], (await templates.ListAsync(desk, default)).Select(t => t.Scope));
        Assert.Contains("already a template", (await Assert.ThrowsAsync<UserFriendlyException>(() =>
            templates.CreateAsync(desk, new DocumentTemplateInput("letter", new() { ["en"] = "Again" }, Html: "<p>x</p>"), admin, default))).Message);

        DocumentRenderer renderer = app.Get<DocumentRenderer>();
        Assert.False(renderer.PdfAvailable);
        Assert.Contains("Templates:Documents:Gotenberg:Url", (await Assert.ThrowsAsync<DocumentServiceException>(() => renderer.PdfAsync("<p>x</p>", default))).Message);

        await templates.DeleteAsync(desk, "letter", admin, default);
        Assert.Equal("<p>site</p>", (await templates.FindAsync(desk, "letter", default))!.Template.Html);
    }
}

/// <summary>AbpNotify's outbox on AbpTemplates: its own templates come along, words and all, and its contract holds.</summary>
public class NotifyBridgeTests
{
    [Fact]
    public async Task The_outbox_renders_through_abp_templates_with_its_own_templates_and_the_sites_words()
    {
        await using TemplatesApp app = await TemplatesApp.StartAsync<NotifyTemplatesHost>(new() { ["Templates:Languages:0"] = "en", ["Templates:Languages:1"] = "ar" });
        INotifyTemplates outbox = app.Get<INotifyTemplates>();
        Assert.IsType<NotifyTemplatesOnAbpTemplates>(outbox);

        // A template registered for AbpNotify's own renderer: still there, still a secret.
        Assert.True(outbox.Has(NotifyTemplatesHost.Code));
        Assert.True(outbox.IsSecret(NotifyTemplatesHost.Code));
        Assert.False(outbox.IsSecret(Definitions.Welcome.Key));
        Assert.Equal(NotifyTemplateKinds.Email, outbox.KindOf(NotifyTemplatesHost.Code));
        Assert.Equal("Asia/Riyadh", outbox.DefaultTimeZone);

        NotifyRendered ar = await outbox.RenderAsync(NotifyTemplatesHost.Code, null, "ar-EG", "UTC", new Dictionary<string, object?> { ["code"] = "4821" }, default);
        Assert.Equal(("ar", "رمزك"), (ar.Language, ar.Subject));
        Assert.Contains("4821", ar.Text);

        // An admin words it the site's way.
        await app.Get<TemplateService>().SaveAsync(NotifyTemplatesHost.Code, new MessageTemplateTextsInput(new() { ["en"] = new("Sign-in code", "Use {{ code }} now.") }),
            Guid.NewGuid(), default);
        NotifyRendered en = await outbox.RenderAsync(NotifyTemplatesHost.Code, null, "en", "UTC", new Dictionary<string, object?> { ["code"] = "4821" }, default);
        Assert.Equal("Sign-in code", en.Subject);

        Assert.Throws<NotifyTemplateException>(() => outbox.KindOf("nope"));
        await Assert.ThrowsAsync<NotifyTemplateException>(() => outbox.RenderAsync("nope", null, "en", "UTC", new Dictionary<string, object?>(), default));
    }
}
