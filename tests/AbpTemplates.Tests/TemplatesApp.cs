using System.Net;
using System.Text;
using AbpConnections;
using AbpNotify;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Volo.Abp;
using Volo.Abp.Autofac;
using Volo.Abp.Data;
using Volo.Abp.EntityFrameworkCore;
using Volo.Abp.EntityFrameworkCore.PostgreSql;
using Volo.Abp.Modularity;

namespace AbpTemplates.Tests;

/// <summary>
/// The application on a database of its own, dropped after: the templates' tables in a schema of its own (<c>words</c>),
/// with the scope kept as <c>ProjectId</c>, as an application that had the tables before keeps them. Needs PostgreSQL:
/// localhost:5432 (postgres/postgres), or the server GUARD_TEST_POSTGRES names.
/// </summary>
public sealed class TemplatesApp : IAsyncDisposable
{
    private static readonly string Server =
        Environment.GetEnvironmentVariable("GUARD_TEST_POSTGRES") is { Length: > 0 } server ? server : "Host=localhost;Port=5432;Username=postgres;Password=postgres";

    private readonly IAbpApplicationWithInternalServiceProvider _app;

    private TemplatesApp(IAbpApplicationWithInternalServiceProvider app) => _app = app;

    public IServiceProvider Services => _app.ServiceProvider;

    public T Get<T>() where T : notnull => Services.GetRequiredService<T>();

    public static async Task<TemplatesApp> StartAsync<THost>(Dictionary<string, string?>? settings = null) where THost : AbpModule
    {
        string database = "abp_templates_" + Guid.NewGuid().ToString("N")[..12];
        Dictionary<string, string?> all = new(settings ?? []) { ["ConnectionStrings:Default"] = $"{Server};Database={database}" };
        IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(all).Build();
        IAbpApplicationWithInternalServiceProvider app = await AbpApplicationFactory.CreateAsync<THost>(o =>
        {
            o.UseAutofac();
            o.Services.ReplaceConfiguration(configuration);
        });
        await app.InitializeAsync();
        TemplatesApp templates = new(app);
        await templates.RunAsync(async db => await db.Database.EnsureCreatedAsync());
        return templates;
    }

    public async Task<T> RunAsync<T>(Func<TemplatesHostDb, Task<T>> work)
    {
        await using AsyncServiceScope scope = Services.CreateAsyncScope();
        return await work((TemplatesHostDb)scope.ServiceProvider.GetRequiredService<ITemplatesDbContext>());
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await RunAsync(async db => await db.Database.EnsureDeletedAsync());
        }
        finally
        {
            await _app.ShutdownAsync();
            _app.Dispose();
        }
    }
}

[ConnectionStringName("Default")]
public sealed class TemplatesHostDb(DbContextOptions<TemplatesHostDb> options) : AbpDbContext<TemplatesHostDb>(options), ITemplatesDbContext, IConnectionsDbContext
{
    public DbSet<MessageTemplate> MessageTemplates => Set<MessageTemplate>();
    public DbSet<DocumentTemplate> DocumentTemplates => Set<DocumentTemplate>();
    public DbSet<Connection> Connections => Set<Connection>();
    public DbSet<ConnectionAccount> ConnectionAccounts => Set<ConnectionAccount>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.ConfigureTemplates("words", scopeColumn: "ProjectId");
        builder.ConfigureConnections("outside");
    }
}

/// <summary>The site: English and Arabic, Riyadh's time, and the product's name in every template.</summary>
public sealed class Site : ITemplateSite
{
    public string TimeZone => "Asia/Riyadh";

    public IReadOnlyDictionary<string, object?> Globals(string language) =>
        new Dictionary<string, object?> { ["product"] = language.StartsWith("ar", StringComparison.Ordinal) ? "المنتج" : "The Product" };

    public IReadOnlyList<TemplateVariable> GlobalVariables => [new("product", new Dictionary<string, string> { ["en"] = "The product's name" })];
}

/// <summary>A document service that answers with a PDF, or with what <see cref="Answer"/> says.</summary>
public sealed class FakeGotenberg : HttpMessageHandler
{
    public HttpStatusCode Answer { get; set; } = HttpStatusCode.OK;

    public List<string> Pages { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Content is MultipartFormDataContent form)
        {
            foreach (HttpContent part in form)
            {
                if (part.Headers.ContentDisposition?.FileName?.Trim('"') == "index.html")
                {
                    Pages.Add(await part.ReadAsStringAsync(cancellationToken));
                }
            }
        }

        return Answer == HttpStatusCode.OK
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Encoding.ASCII.GetBytes("%PDF-1.7 fake")) }
            : new HttpResponseMessage(Answer) { Content = new StringContent("busy") };
    }
}

public static class Definitions
{
    public static readonly TemplateDefinition Welcome = new("people.welcome", TemplateKinds.Email,
        new Dictionary<string, string> { ["en"] = "Welcome", ["ar"] = "ترحيب" }, new Dictionary<string, string> { ["en"] = "Sent to someone new." },
        new Dictionary<string, TemplateText>
        {
            ["en"] = new("Welcome to {{ product }}, {{ name }}", "Hello **{{ name }}**, you joined on {{ joined | date: '%Y-%m-%d %H:%M' }}."),
            ["ar"] = new("مرحبًا بك في {{ product }}", "أهلًا {{ name }}."),
        },
        [new TemplateVariable("name", new Dictionary<string, string> { ["en"] = "Their name" })],
        new Dictionary<string, object?> { ["name"] = "Sara", ["joined"] = new DateTime(2026, 11, 30, 21, 30, 0, DateTimeKind.Utc) });

    public static readonly TemplateDefinition Chat = new("people.chat", TemplateKinds.Message,
        new Dictionary<string, string> { ["en"] = "Chat" }, new Dictionary<string, string>(),
        new Dictionary<string, TemplateText> { ["en"] = new(null, "{{ name }} said hello") }, [], new Dictionary<string, object?> { ["name"] = "Ben" });
}

[DependsOn(typeof(AbpTemplatesModule), typeof(AbpEntityFrameworkCorePostgreSqlModule), typeof(AbpAutofacModule))]
public sealed class TemplatesHost : AbpModule
{
    public override void ConfigureServices(ServiceConfigurationContext context)
    {
        context.Services.AddAbpDbContext<TemplatesHostDb>(options =>
        {
            options.ReplaceDbContext<ITemplatesDbContext>();
            options.ReplaceDbContext<IConnectionsDbContext>();
        });
        Configure<AbpDbContextOptions>(options => options.UseNpgsql());
        Configure<AbpTemplatesOptions>(o => o.Add(Definitions.Welcome).Add(Definitions.Chat));
        context.Services.AddSingleton<ITemplateSite, Site>();
        context.Services.AddSingleton<FakeGotenberg>();
        context.Services.AddHttpClient(DocumentRenderer.HttpClientName).ConfigurePrimaryHttpMessageHandler(sp => sp.GetRequiredService<FakeGotenberg>());
    }
}

/// <summary>The same, with AbpNotify's outbox rendering through AbpTemplates, and a template registered for AbpNotify's own renderer.</summary>
[DependsOn(typeof(TemplatesHost), typeof(AbpTemplatesNotifyModule))]
public sealed class NotifyTemplatesHost : AbpModule
{
    public const string Code = "people.code";

    public override void ConfigureServices(ServiceConfigurationContext context)
    {
        context.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        Configure<NotifyTemplateOptions>(o => o.Add(new NotifyTemplate(Code, NotifyTemplateKinds.Email, new Dictionary<string, NotifyTemplateText>
        {
            ["en"] = new("Your code", "Your code is {{ code }}."),
            ["ar"] = new("رمزك", "رمزك هو {{ code }}."),
        }, Secret: true)));
    }
}
