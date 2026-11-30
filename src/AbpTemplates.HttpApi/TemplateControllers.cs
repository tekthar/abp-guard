using System.Text.Json.Nodes;
using AbpGuard.Acting;
using Json.Schema;
using Microsoft.AspNetCore.Mvc;
using Volo.Abp;
using Volo.Abp.AspNetCore.Mvc;
using Volo.Abp.Domain.Entities;

namespace AbpTemplates;

/// <summary>What the document templates page shows: the templates, and whether PDFs can be made here.</summary>
public sealed record DocumentTemplateListDto(bool Pdf, List<DocumentTemplateDto> Templates);

/// <summary>A preview: the template as it is, or with unsaved changes, filled with its sample or the data given.</summary>
public sealed record DocumentPreviewInput(DocumentTemplateInput? Draft = null, JsonNode? Data = null, string Format = DocumentFormats.Html);

/// <summary>The caller's account: who a saved text or template is by.</summary>
[ApiExplorerSettings(IgnoreApi = false)]
public abstract class TemplatesControllerBase(ActingContext acting) : AbpControllerBase
{
    protected Guid Me => acting.SubjectId ?? throw new Volo.Abp.Authorization.AbpAuthorizationException("Not signed in.");
}

/// <summary>
/// The site's message templates: what each is for, its variables, the built-in texts and the site's own, a preview with
/// its sample, and saving or reverting the site's texts.
/// </summary>
[Route("api/templates/messages")]
public class MessageTemplatesController(TemplateService templates, ITemplateRights rights, ActingContext acting) : TemplatesControllerBase(acting)
{
    [HttpGet]
    public async Task<List<MessageTemplateSummaryDto>> List(CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await templates.ListAsync(ct);
    }

    [HttpGet("{key}")]
    public async Task<MessageTemplateDto> Get(string key, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await templates.GetAsync(key, ct);
    }

    /// <summary>Replaces the site's texts (by language); an empty set goes back to the built-in ones.</summary>
    [HttpPut("{key}")]
    public async Task<MessageTemplateDto> Save(string key, [FromBody] MessageTemplateTextsInput input, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await templates.SaveAsync(key, input, Me, ct);
    }

    [HttpDelete("{key}")]
    public async Task<MessageTemplateDto> Revert(string key, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await templates.SaveAsync(key, new MessageTemplateTextsInput([]), Me, ct);
    }

    [HttpPost("{key}/preview"), Reads]
    public async Task<RenderedTemplate> Preview(string key, [FromBody] MessageTemplatePreviewInput input, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await templates.PreviewAsync(key, input, ct);
    }
}

/// <summary>A scope's own words for the message templates sent about it, each over the site's text and the built-in one.</summary>
[Route("api/templates/scopes/{scope}/messages")]
public class ScopeMessageTemplatesController(TemplateService templates, ITemplateRights rights, ActingContext acting) : TemplatesControllerBase(acting)
{
    [HttpGet]
    public async Task<List<MessageTemplateSummaryDto>> List(string scope, CancellationToken ct)
    {
        Guid id = await rights.ManagedScopeAsync(scope, ct);
        return await templates.ScopeListAsync(id, await rights.ScopeMessagesAsync(id, ct), ct);
    }

    [HttpGet("{template}")]
    public async Task<MessageTemplateDto> Get(string scope, string template, CancellationToken ct)
    {
        Guid id = await KnownAsync(scope, template, ct);
        return await templates.GetScopeAsync(id, template, ct);
    }

    /// <summary>Replaces the scope's texts (by language); an empty set goes back to the site's.</summary>
    [HttpPut("{template}")]
    public async Task<MessageTemplateDto> Save(string scope, string template, [FromBody] MessageTemplateTextsInput input, CancellationToken ct)
    {
        Guid id = await KnownAsync(scope, template, ct);
        await templates.SaveScopeAsync(id, template, input.Texts, Me, ct);
        return await templates.GetScopeAsync(id, template, ct);
    }

    [HttpDelete("{template}")]
    public async Task<MessageTemplateDto> Revert(string scope, string template, CancellationToken ct)
    {
        Guid id = await KnownAsync(scope, template, ct);
        await templates.SaveScopeAsync(id, template, [], Me, ct);
        return await templates.GetScopeAsync(id, template, ct);
    }

    [HttpPost("{template}/preview"), Reads]
    public async Task<RenderedTemplate> Preview(string scope, string template, [FromBody] MessageTemplatePreviewInput input, CancellationToken ct) =>
        await templates.PreviewAsync(template, input, ct, await KnownAsync(scope, template, ct));

    /// <summary>The scope, when the caller manages it and the template is one it may word its own way.</summary>
    private async Task<Guid> KnownAsync(string scope, string template, CancellationToken ct)
    {
        Guid id = await rights.ManagedScopeAsync(scope, ct);
        return (await rights.ScopeMessagesAsync(id, ct)).Contains(template) ? id : throw new EntityNotFoundException(typeof(TemplateDefinition), template);
    }
}

/// <summary>The site's document templates: listed, made, changed, removed, and previewed as HTML or a PDF.</summary>
[Route("api/templates/documents")]
public class DocumentTemplatesController(DocumentTemplateService templates, DocumentPreviews previews, DocumentRenderer renderer, ITemplateRights rights,
    ActingContext acting) : TemplatesControllerBase(acting)
{
    [HttpGet]
    public async Task<DocumentTemplateListDto> List(CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return new DocumentTemplateListDto(renderer.PdfAvailable, await templates.ListAsync(null, ct));
    }

    [HttpGet("{key}")]
    public async Task<DocumentTemplateDto> Get(string key, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await templates.GetAsync(null, key, ct);
    }

    [HttpPost]
    public async Task<DocumentTemplateDto> Create([FromBody] DocumentTemplateInput input, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await templates.CreateAsync(null, input, Me, ct);
    }

    [HttpPut("{key}")]
    public async Task<DocumentTemplateDto> Update(string key, [FromBody] DocumentTemplateInput input, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await templates.UpdateAsync(null, key, input, Me, ct);
    }

    [HttpDelete("{key}")]
    public async Task<NoContentResult> Delete(string key, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        await templates.DeleteAsync(null, key, Me, ct);
        return NoContent();
    }

    /// <summary>A new template's preview, before it's saved.</summary>
    [HttpPost("preview"), Reads]
    public async Task<IActionResult> PreviewNew([FromBody] DocumentPreviewInput input, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await previews.PreviewAsync(this, null, null, input, ct);
    }

    [HttpPost("{key}/preview"), Reads]
    public async Task<IActionResult> Preview(string key, [FromBody] DocumentPreviewInput input, CancellationToken ct)
    {
        await rights.EnsureMayManageAsync(null, ct);
        return await previews.PreviewAsync(this, null, key, input, ct);
    }
}

/// <summary>A scope's own document templates, for its admins; its list shows the site's it uses too.</summary>
[Route("api/templates/scopes/{scope}/documents")]
public class ScopeDocumentTemplatesController(DocumentTemplateService templates, DocumentPreviews previews, DocumentRenderer renderer, ITemplateRights rights,
    ActingContext acting) : TemplatesControllerBase(acting)
{
    [HttpGet]
    public async Task<DocumentTemplateListDto> List(string scope, CancellationToken ct) =>
        new(renderer.PdfAvailable, await templates.ListAsync(await rights.ManagedScopeAsync(scope, ct), ct));

    [HttpGet("{template}")]
    public async Task<DocumentTemplateDto> Get(string scope, string template, CancellationToken ct) =>
        await templates.GetAsync(await rights.ManagedScopeAsync(scope, ct), template, ct);

    [HttpPost]
    public async Task<DocumentTemplateDto> Create(string scope, [FromBody] DocumentTemplateInput input, CancellationToken ct) =>
        await templates.CreateAsync(await rights.ManagedScopeAsync(scope, ct), input, Me, ct);

    [HttpPut("{template}")]
    public async Task<DocumentTemplateDto> Update(string scope, string template, [FromBody] DocumentTemplateInput input, CancellationToken ct) =>
        await templates.UpdateAsync(await rights.ManagedScopeAsync(scope, ct), template, input, Me, ct);

    [HttpDelete("{template}")]
    public async Task<NoContentResult> Delete(string scope, string template, CancellationToken ct)
    {
        await templates.DeleteAsync(await rights.ManagedScopeAsync(scope, ct), template, Me, ct);
        return NoContent();
    }

    [HttpPost("preview"), Reads]
    public async Task<IActionResult> PreviewNew(string scope, [FromBody] DocumentPreviewInput input, CancellationToken ct) =>
        await previews.PreviewAsync(this, await rights.ManagedScopeAsync(scope, ct), null, input, ct);

    [HttpPost("{template}/preview"), Reads]
    public async Task<IActionResult> Preview(string scope, string template, [FromBody] DocumentPreviewInput input, CancellationToken ct) =>
        await previews.PreviewAsync(this, await rights.ManagedScopeAsync(scope, ct), template, input, ct);
}

/// <summary>
/// A template's preview, for its admins: its HTML page, served as text so a browser shows it and never runs it here, or
/// its PDF.
/// </summary>
public sealed class DocumentPreviews(DocumentTemplateService templates, DocumentRenderer renderer) : Volo.Abp.DependencyInjection.ITransientDependency
{
    public async Task<IActionResult> PreviewAsync(ControllerBase controller, Guid? scopeId, string? key, DocumentPreviewInput input, CancellationToken ct)
    {
        (DocumentTemplate draft, JsonSchema? schema) = await templates.DraftAsync(scopeId, key, input.Draft ?? new DocumentTemplateInput(), ct);
        JsonNode? data = input.Data ?? DocumentTemplateService.Parse(draft.Sample);
        if (DocumentTemplateService.Fits(schema, data) is { Count: > 0 } problems)
        {
            throw new UserFriendlyException($"The data doesn't fit the schema: {string.Join("; ", problems)}.");
        }

        string page;
        try
        {
            page = await renderer.HtmlAsync(draft, data, null, ct);
        }
        catch (TemplateException ex)
        {
            throw new UserFriendlyException($"The template doesn't render: {ex.Message}");
        }

        controller.Response.Headers.ContentSecurityPolicy = DocumentRenderer.PagePolicy + "; sandbox";
        controller.Response.Headers.XContentTypeOptions = "nosniff";
        return input.Format == DocumentFormats.Pdf
            ? controller.File(await renderer.PdfAsync(page, ct), "application/pdf", $"{draft.Key}.pdf")
            : controller.Content(page, "text/plain; charset=utf-8");
    }
}
