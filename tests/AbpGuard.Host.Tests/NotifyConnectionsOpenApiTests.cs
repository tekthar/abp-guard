using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using AbpConnections;
using AbpGuard;
using AbpNotify;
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

namespace AbpGuard.Host.Tests;

/// <summary>
/// AbpNotify's and AbpConnections' API documents, kept in docs/openapi/abpnotify.json and docs/openapi/abpconnections.json
/// beside Guard's: what a host's screens generate their types from (@abpjs/ui's notify and connections areas). A host of
/// the two HttpApi modules alone serves them; making a document reads the routes and never runs an action, so it needs no
/// database. Fails when a kept copy differs, as it does after any change to the API or the version;
/// ABP_GUARD_UPDATE_OPENAPI=1 writes them instead.
/// </summary>
public sealed class NotifyConnectionsOpenApiTests
{
    [Fact]
    public Task The_kept_notify_document_is_the_one_the_API_serves() =>
        CheckAsync(DocumentsHostModule.Notify, ["/api/notify/mail/settings", "/api/notify/mail/log/{id}/retry", "/api/notify/me/channels", "/api/notify/targets"]);

    [Fact]
    public Task The_kept_connections_document_is_the_one_the_API_serves() =>
        CheckAsync(DocumentsHostModule.Connections, ["/api/connections/types", "/api/connections/{id}/authorize", "/api/connections/mine"]);

    private static async Task CheckAsync(string name, string[] expectedPaths)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Host.UseAutofac();
        await builder.AddApplicationAsync<DocumentsHostModule>();
        await using WebApplication app = builder.Build();
        await app.InitializeApplicationAsync();
        await app.StartAsync();

        string served = await app.GetTestClient().GetStringAsync($"/openapi/{name}.json");
        JsonNode document = JsonNode.Parse(served)!;
        string[] paths = [.. document["paths"]!.AsObject().Select(p => p.Key)];
        foreach (string path in expectedPaths)
        {
            Assert.Contains(path, paths);
        }

        Assert.All(paths, p => Assert.StartsWith(name == DocumentsHostModule.Notify ? "/api/notify" : "/api/connections", p));
        Assert.Equal(AbpGuardModule.Version, (string?)document["info"]!["version"]);

        string text = document.ToJsonString(new JsonSerializerOptions { WriteIndented = true }).Replace("\r\n", "\n") + "\n";
        string kept = Path.Combine(RepositoryRoot(), "docs", "openapi", $"{name}.json");
        if (Environment.GetEnvironmentVariable("ABP_GUARD_UPDATE_OPENAPI") == "1")
        {
            Directory.CreateDirectory(Path.GetDirectoryName(kept)!);
            await File.WriteAllTextAsync(kept, text);
            return;
        }

        Assert.True(File.Exists(kept), $"docs/openapi/{name}.json is missing: run the host tests with ABP_GUARD_UPDATE_OPENAPI=1.");
        string expected = (await File.ReadAllTextAsync(kept)).Replace("\r\n", "\n");
        Assert.True(expected == text,
            $"docs/openapi/{name}.json differs from the API: run the host tests with ABP_GUARD_UPDATE_OPENAPI=1 and commit the change, "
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

/// <summary>The two HttpApi modules and nothing else, each module's actions as its own document, with no servers.</summary>
[DependsOn(typeof(AbpAutofacModule), typeof(AbpNotifyHttpApiModule), typeof(AbpConnectionsHttpApiModule))]
public sealed class DocumentsHostModule : AbpModule
{
    public const string Notify = "abpnotify";
    public const string Connections = "abpconnections";

    public override void ConfigureServices(ServiceConfigurationContext context)
    {
        context.Services.AddOpenApi(Notify, options => Configure(options, typeof(AbpNotifyHttpApiModule).Assembly, "AbpNotify API",
            "AbpNotify.HttpApi's actions under api/notify: mail settings, the mail log, notices, people's channels and devices, "
            + "teams' channel targets."));
        context.Services.AddOpenApi(Connections, options => Configure(options, typeof(AbpConnectionsHttpApiModule).Assembly, "AbpConnections API",
            "AbpConnections.HttpApi's actions under api/connections: the site's and a scope's connections, and the ones a person "
            + "signs in to themselves (mine)."));
    }

    public override void OnApplicationInitialization(ApplicationInitializationContext context)
    {
        IApplicationBuilder app = context.GetApplicationBuilder();
        app.UseRouting();
        app.UseConfiguredEndpoints(endpoints => endpoints.MapOpenApi());
    }

    private static void Configure(OpenApiOptions options, Assembly assembly, string title, string description)
    {
        options.ShouldInclude = d => d.ActionDescriptor is ControllerActionDescriptor action && action.ControllerTypeInfo.Assembly == assembly;
        options.AddDocumentTransformer((document, _, _) =>
        {
            document.Servers?.Clear(); // the kept copy doesn't depend on where it was made
            document.Info.Title = title;
            document.Info.Version = AbpGuardModule.Version;
            document.Info.Description = description
                + " Errors are ABP's: { \"error\": { \"code\", \"message\", \"details\", \"data\", \"validationErrors\" } }; "
                + "a step-up asked is 403 step_up_required with data { level, category, methods, appCodeAlone, maxAgeSeconds }.";
            return Task.CompletedTask;
        });
    }
}
