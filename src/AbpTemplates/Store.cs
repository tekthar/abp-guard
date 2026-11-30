using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Volo.Abp.Data;
using Volo.Abp.DependencyInjection;
using Volo.Abp.Domain.Entities;
using Volo.Abp.EntityFrameworkCore;
using Volo.Abp.Uow;

namespace AbpTemplates;

/// <summary>
/// An admin's texts for a template, for the site (no scope) or one scope, by language. A language it doesn't have falls
/// back to the layer below: the scope's to the site's, the site's to the built-in.
/// </summary>
public class MessageTemplate : Entity<Guid>
{
    protected MessageTemplate()
    {
    }

    public MessageTemplate(Guid id, Guid? scopeId, string key) : base(id)
    {
        ScopeId = scopeId;
        Key = key;
    }

    public Guid? ScopeId { get; private set; }
    public string Key { get; private set; } = null!;
    public Dictionary<string, TemplateText> Texts { get; set; } = [];
    public Guid? UpdatedBy { get; set; }
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// A document template: the site's (no scope) or one scope's, by key. HTML with Liquid in it and CSS, filled from JSON data
/// that its schema, when it has one, checks; a sample to preview it with.
/// </summary>
public class DocumentTemplate : Entity<Guid>
{
    protected DocumentTemplate()
    {
    }

    public DocumentTemplate(Guid id, Guid? scopeId, string key, Guid? createdBy) : base(id)
    {
        ScopeId = scopeId;
        Key = key;
        CreatedBy = createdBy;
        UpdatedBy = createdBy;
    }

    public Guid? ScopeId { get; private set; }
    public string Key { get; private set; } = null!;
    public Dictionary<string, string> Names { get; set; } = [];
    public string? Description { get; set; }

    /// <summary>The document's language (its page's lang and direction); the site's default when null.</summary>
    public string? Language { get; set; }

    public string Html { get; set; } = "";
    public string Css { get; set; } = "";
    public string? DataSchema { get; set; }
    public string? Sample { get; set; }
    public Guid? CreatedBy { get; private set; }
    public DateTime CreatedAt { get; private set; } = DateTime.UtcNow;
    public Guid? UpdatedBy { get; set; }
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// The templates' tables, as the application has them in its own context: its migrations make them, and its context
/// says it replaces this one (<c>[ReplaceDbContext(typeof(ITemplatesDbContext))]</c>).
/// </summary>
[ConnectionStringName("Default")]
public interface ITemplatesDbContext : IEfCoreDbContext
{
    DbSet<MessageTemplate> MessageTemplates { get; }
    DbSet<DocumentTemplate> DocumentTemplates { get; }
}

/// <summary>The tables' names, for an application whose tables were made before under other names.</summary>
public sealed record TemplatesTables(string Messages = "message_templates", string Documents = "document_templates");

/// <summary>The templates' model: <c>builder.ConfigureTemplates()</c> in the application context's <c>OnModelCreating</c>.</summary>
public static class TemplatesModel
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>
    /// Maps the tables in <paramref name="schema"/> (the context's default when null), under <paramref name="tables"/>'
    /// names, with the scope in <paramref name="scopeColumn"/> (an application that kept its scope as <c>ProjectId</c>
    /// keeps it so).
    /// </summary>
    public static ModelBuilder ConfigureTemplates(this ModelBuilder builder, string? schema = null, TemplatesTables? tables = null, string scopeColumn = "ScopeId")
    {
        tables ??= new TemplatesTables();
        builder.Entity<MessageTemplate>(b =>
        {
            b.ToTable(tables.Messages, schema);
            b.HasKey(t => t.Id);
            b.Property(t => t.Id).ValueGeneratedNever();
            b.Property(t => t.ScopeId).HasColumnName(scopeColumn);
            b.Property(t => t.Key).HasMaxLength(100).IsRequired();
            b.HasIndex(t => new { t.ScopeId, t.Key }).IsUnique().AreNullsDistinct(false);
            b.Property(t => t.Texts).AsJson();
        });

        builder.Entity<DocumentTemplate>(b =>
        {
            b.ToTable(tables.Documents, schema);
            b.HasKey(t => t.Id);
            b.Property(x => x.Id).ValueGeneratedNever();
            b.Property(t => t.ScopeId).HasColumnName(scopeColumn);
            b.Property(x => x.Key).HasMaxLength(60).IsRequired();
            b.HasIndex(x => new { x.ScopeId, x.Key }).IsUnique().AreNullsDistinct(false);
            b.Property(x => x.Description).HasMaxLength(2000);
            b.Property(x => x.Language).HasMaxLength(35);
            b.Property(x => x.Html).IsRequired();
            b.Property(x => x.Css).IsRequired();
            b.Property(x => x.DataSchema).HasColumnType("jsonb");
            b.Property(x => x.Sample).HasColumnType("jsonb");
            b.Property(x => x.Names).AsJson();
        });

        return builder;
    }

    private static PropertyBuilder<T> AsJson<T>(this PropertyBuilder<T> property) where T : class, new()
    {
        property.HasColumnType("jsonb").HasConversion(
            v => JsonSerializer.Serialize(v, Json),
            v => JsonSerializer.Deserialize<T>(v, Json) ?? new T(),
            new ValueComparer<T>(
                (a, b) => JsonSerializer.Serialize(a, Json) == JsonSerializer.Serialize(b, Json),
                v => JsonSerializer.Serialize(v, Json).GetHashCode(),
                v => JsonSerializer.Deserialize<T>(JsonSerializer.Serialize(v, Json), Json)!));
        return property;
    }
}

/// <summary>Runs the templates' work in a unit of work: the caller's when there is one, or a new one.</summary>
public class TemplatesDb(IUnitOfWorkManager unitOfWorkManager, IDbContextProvider<ITemplatesDbContext> provider) : ITransientDependency
{
    public async Task<T> RunAsync<T>(Func<ITemplatesDbContext, Task<T>> work, CancellationToken cancellationToken = default, bool requiresNew = false)
    {
        using IUnitOfWork uow = unitOfWorkManager.Begin(requiresNew: requiresNew);
        ITemplatesDbContext db = await provider.GetDbContextAsync();
        T result = await work(db);
        await uow.CompleteAsync(cancellationToken);
        return result;
    }

    public Task RunAsync(Func<ITemplatesDbContext, Task> work, CancellationToken cancellationToken = default, bool requiresNew = false) =>
        RunAsync<bool>(async db => { await work(db); return true; }, cancellationToken, requiresNew);
}
