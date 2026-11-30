# Templates (AbpTemplates)

AbpTemplates renders what an application sends and makes: messages (mail, chat, an item's text) from templates an
admin can word for the site or for one scope, and documents (HTML filled from data, made into PDFs). It needs nothing of
the rest of Guard but PostgreSQL.

| Package | What it holds |
|---|---|
| `AbpTemplates` | The engine, the catalog, the stored texts and document templates, the tables' model, the PDF renderer. |
| `AbpTemplates.HttpApi` | The API under `api/templates` ([docs/openapi/abptemplates.json](openapi/abptemplates.json)); who may manage what is `ITemplateRights`. |
| `AbpTemplates.Notify` | AbpNotify's outbox renders through AbpTemplates, in place of its own placeholders. |

## The engine

Liquid ([Fluid](https://github.com/sebastienros/fluid)), sandboxed: no file access (`include` and `render` find
nothing), no reflection over .NET objects (models are plain values: text, numbers, dates, booleans, lists and
dictionaries of them), at most 50,000 steps and 10 levels of recursion, 256 KB of output, and 50,000 characters of
source. A template that breaks a limit, or doesn't parse, is a `TemplateException` that says where.

- **Message bodies are Markdown.** A value is escaped as it's written: punctuation Markdown reads as structure gets a
  backslash, and a line break becomes a space, so a person's text can't start a heading, a list, a table row or a link
  of its own. The Markdown becomes HTML with raw HTML off (`RenderedTemplate.Html`) and plain text (`.Text`).
- **Subjects** are written as they are, on one line.
- **Documents are HTML.** Every value is escaped as HTML, and the `raw` filter escapes too: data can't add markup. The
  template's own markup is its author's.
- **Dates** show in the reader's time zone (the site's when they have none), in their language's culture.

## Message templates

The application registers what it sends, in code:

```csharp
Configure<AbpTemplatesOptions>(o => o.Add(new TemplateDefinition(
    "people.welcome", TemplateKinds.Email,
    Names: new Dictionary<string, string> { ["en"] = "Welcome" },
    Descriptions: new Dictionary<string, string> { ["en"] = "Sent to someone new." },
    Defaults: new Dictionary<string, TemplateText>
    {
        ["en"] = new("Welcome, {{ name }}", "Hello **{{ name }}**."),
        ["ar"] = new("مرحبًا {{ name }}", "أهلًا **{{ name }}**."),
    },
    Variables: [new("name", new Dictionary<string, string> { ["en"] = "Their name" })],
    Sample: new Dictionary<string, object?> { ["name"] = "Sara" }) { Secret = false }));
```

Every template has a text in `AbpTemplatesOptions.SourceLanguage` (English by default). `TemplateService.RenderAsync(key,
scopeId, language, timeZone, model)` renders it for a reader:

- **Which words:** the scope's own, else the site's, else the built-in, language by language.
- **Which language:** the reader's, then without its region (`ar` for `ar-SA`), then the site's default
  (`ITemplateLanguages`); the first the template has.
- **Globals:** `ITemplateSite.Globals(language)` adds values every template may use, the product's name say; the
  model's own win on a name.

An admin's texts are checked before they're kept: each language is one of the site's, a mail has a subject, and each
text parses and renders with the template's sample. A preview renders unsaved texts with the sample. A scope may word
only the templates `ITemplateRights.ScopeMessagesAsync` names for it.

## Document templates

A document template is the site's or a scope's, by key (a scope's own wins on its key): names by language, a language
(the page's `lang` and direction), HTML with Liquid, CSS, a JSON Schema for its data and a sample. Saving checks that the
Liquid parses, the schema is one, and the sample fits it and renders.

Its Liquid sees `data` (the JSON given), the item it's for (`item` by default, `DocumentsOptions.ItemName`), `now` and the
site's globals. The page it goes in carries a Content-Security-Policy that lets nothing load or run: its own inline
styles, and pictures and fonts only as `data:` addresses. A preview is served as text, so a browser never runs it.

PDFs come from [Gotenberg](https://gotenberg.dev) (`Templates:Documents:Gotenberg:Url`, for example
`http://gotenberg:3000`); without it, HTML works and a PDF says the service isn't set up. The page's own CSS sizes it
(`@page`). A PDF is at most `MaxFileBytes` (20 MB), and one takes at most `TimeoutSeconds` (60).

## In the application

```csharp
[DependsOn(typeof(AbpTemplatesHttpApiModule), typeof(AbpTemplatesNotifyModule))]
public class MyModule : AbpModule { ... }

// The tables, in your context (it replaces ITemplatesDbContext):
builder.ConfigureTemplates(schema: "app", scopeColumn: "ScopeId");
```

`ConfigureTemplates` takes the tables' names (`TemplatesTables`) and the scope's column, so tables an application made
before keep their names (`scopeColumn: "ProjectId"`). Then give, or keep the defaults:

| Seam | What it answers | Default |
|---|---|---|
| `ITemplateLanguages` | the site's languages, its default, and where a language falls back | `Templates:Languages` (the first is the default), or only the source language |
| `ITemplateSite` | the site's time zone, and the globals every template gets | `Templates:TimeZone` (UTC), none |
| `ITemplateAudit` | a text saved, a document template made, changed or deleted | the log |
| `ITemplateRights` (HttpApi) | who manages the site's and a scope's templates, a scope by its key, which messages a scope words | site admins (`GuardAdmin`) for the site's; no scopes |

A scope deleted for good: `TemplateService.ForgetScopeAsync` and `DocumentTemplateService.ForgetScopeAsync` take its own
texts and templates away.

## With AbpNotify

`AbpTemplatesNotifyModule` makes the outbox render through AbpTemplates (`INotifyTemplates`). It keeps the outbox's
contract: the reader's language, then without its region, then the default; a template or text that's missing or
doesn't render fails the message with its reason; a template carries a secret when its definition says so
(`TemplateDefinition.Secret`). The templates registered for AbpNotify's own renderer (`NotifyTemplateOptions`, Guard's
mail among them) join the catalog, their texts as the built-in ones, so admins can word them too.

## Routes

| Route | What |
|---|---|
| `GET messages`, `GET`, `PUT`, `DELETE messages/{key}`, `POST messages/{key}/preview` | The site's message templates, a template's texts, replacing or reverting them, a preview |
| `GET scopes/{scope}/messages` and the same under it (`{template}`) | A scope's own words, for the templates it sends |
| `GET documents`, `POST documents`, `GET`, `PUT`, `DELETE documents/{key}` | The site's document templates (`pdf`: whether PDFs can be made) |
| `POST documents/preview`, `POST documents/{key}/preview` | A preview, of a new template or with unsaved changes (`draft`, `data`, `format`: `html` or `pdf`) |
| `GET scopes/{scope}/documents` and the same under it | A scope's own document templates, with the site's it uses |
