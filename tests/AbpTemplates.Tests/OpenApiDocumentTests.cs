using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Volo.Abp;
using Volo.Abp.Autofac;
using Volo.Abp.Modularity;

namespace AbpTemplates.Tests;

/// <summary>
/// AbpTemplates' API document, kept in docs/openapi/abptemplates.json beside the others: what a host's screens generate
/// their types from (@abpjs/ui's templates area). A host of the HttpApi module alone serves it; making a document reads
/// the routes and never runs an action, so it needs no database. Fails when the kept copy differs, as it does after any
/// change to the API or the version; ABP_GUARD_UPDATE_OPENAPI=1 writes it instead.
/// </summary>
public sealed class OpenApiDocumentTests
{
    [Fact]
    public async Task The_kept_templates_document_is_the_one_the_API_serves()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Host.UseAutofac();
        await builder.AddApplicationAsync<TemplatesDocumentHost>();
        await using WebApplication app = builder.Build();
        await app.InitializeApplicationAsync();
        await app.StartAsync();

        JsonNode document = JsonNode.Parse(await app.GetTestClient().GetStringAsync($"/openapi/{TemplatesDocumentHost.Name}.json"))!;
        string[] paths = [.. document["paths"]!.AsObject().Select(p => p.Key)];
        foreach (string path in (string[])["/api/templates/messages/{key}/preview", "/api/templates/scopes/{scope}/messages/{template}",
                     "/api/templates/documents/{key}/preview", "/api/templates/scopes/{scope}/documents"])
        {
            Assert.Contains(path, paths);
        }

        Assert.All(paths, p => Assert.StartsWith("/api/templates/", p));
        Assert.Equal(TemplatesDocumentHost.Version, (string?)document["info"]!["version"]);

        string text = document.ToJsonString(new JsonSerializerOptions { WriteIndented = true }).Replace("\r\n", "\n") + "\n";
        string kept = Path.Combine(RepositoryRoot(), "docs", "openapi", $"{TemplatesDocumentHost.Name}.json");
        if (Environment.GetEnvironmentVariable("ABP_GUARD_UPDATE_OPENAPI") == "1")
        {
            await File.WriteAllTextAsync(kept, text);
            return;
        }

        Assert.True(File.Exists(kept), $"docs/openapi/{TemplatesDocumentHost.Name}.json is missing: run the tests with ABP_GUARD_UPDATE_OPENAPI=1.");
        Assert.True((await File.ReadAllTextAsync(kept)).Replace("\r\n", "\n") == text,
            $"docs/openapi/{TemplatesDocumentHost.Name}.json differs from the API: run the tests with ABP_GUARD_UPDATE_OPENAPI=1 and commit the change, "
            + "then regenerate the screens' types from it.");
    }

    private static string RepositoryRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "AbpGuard.slnx")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("AbpGuard.slnx not found above the test's folder.");
    }
}

/// <summary>The templates' HttpApi module and nothing else, its actions as their own document, with no servers.</summary>
[DependsOn(typeof(AbpAutofacModule), typeof(AbpTemplatesHttpApiModule))]
public sealed class TemplatesDocumentHost : AbpModule
{
    public const string Name = "abptemplates";

    /// <summary>The packages' version (VersionPrefix), as the document names it.</summary>
    public static string Version => typeof(AbpTemplatesModule).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];

    public override void ConfigureServices(ServiceConfigurationContext context) =>
        context.Services.AddOpenApi(Name, options =>
        {
            Assembly assembly = typeof(AbpTemplatesHttpApiModule).Assembly;
            options.ShouldInclude = d => d.ActionDescriptor is ControllerActionDescriptor action && action.ControllerTypeInfo.Assembly == assembly;
            options.AddDocumentTransformer((document, _, _) =>
            {
                document.Servers?.Clear(); // the kept copy doesn't depend on where it was made
                document.Info.Title = "AbpTemplates API";
                document.Info.Version = Version;
                document.Info.Description = "AbpTemplates.HttpApi's actions under api/templates: message templates and their admins' texts for the site and a "
                    + "scope, with previews; document templates, made, changed, removed and previewed as HTML or a PDF. Errors are ABP's: "
                    + "{ \"error\": { \"code\", \"message\", \"details\", \"data\", \"validationErrors\" } }.";
                return Task.CompletedTask;
            });
        });

    public override void OnApplicationInitialization(ApplicationInitializationContext context)
    {
        IApplicationBuilder app = context.GetApplicationBuilder();
        app.UseRouting();
        app.UseConfiguredEndpoints(endpoints => endpoints.MapOpenApi());
    }
}
