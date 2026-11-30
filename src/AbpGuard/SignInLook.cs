using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using AbpGuard.Domain;
using AbpGuard.Services;
using Volo.Abp;
using Volo.Abp.DependencyInjection;

namespace AbpGuard;

/// <summary>
/// What a site admin sets for the sign-in page (0.16.0, docs/sign-in-look.md): the layout (split, card over the image, or
/// the form alone), which side the image is on, the image and its point kept in view (percent from the start and the
/// top), a logo, and a headline and a line under it in each language. A null image is the host's own photo, if it gives
/// one (<see cref="ISignInPictures.DefaultImage"/>); a null logo is the host's. <see cref="Color"/> is the page's own brand
/// colour (its button, its logo tile), and <see cref="Background"/> the centred layout's background, each #rrggbb; null
/// keeps the host's.
/// </summary>
public sealed record SignInLookInput(
    string Layout,
    string ImageSide,
    string? Image,
    int FocusX,
    int FocusY,
    string? Logo,
    Dictionary<string, string>? Headline,
    Dictionary<string, string>? Message,
    string? Color = null,
    string? Background = null);

/// <summary>
/// The look as the sign-in page draws it: <see cref="SignInLookInput"/>'s choices, with each picture's address for anyone
/// (<c>GET api/guard/sign-in/images/{file}</c>) beside its file name. <see cref="ImageUrl"/> is null when there's neither
/// an image nor the host's own photo.
/// </summary>
public sealed record SignInLookDto(
    string Layout,
    string ImageSide,
    string? Image,
    string? ImageUrl,
    int FocusX,
    int FocusY,
    string? Logo,
    string? LogoUrl,
    Dictionary<string, string> Headline,
    Dictionary<string, string> Message,
    string? Color = null,
    string? Background = null);

/// <summary>
/// An uploaded picture for the sign-in page: its file name, which the look names once saved, and where an admin sees it
/// before then (the host's own address, behind sign-in; null when the host gives none).
/// </summary>
public sealed record SignInPictureDto(string File, string? PreviewUrl);

/// <summary>A picture's bytes and type, as the sign-in page's open address sends them.</summary>
public sealed record SignInPicture(byte[] Bytes, string ContentType);

/// <summary>
/// Where the sign-in look is kept: Guard's own table by default (<see cref="GuardSignInLookStore"/>). A host that keeps it
/// itself (a table it had before) gives its own; the look goes in and out as JSON, which Guard checks either way.
/// </summary>
public interface ISignInLookStore
{
    /// <summary>The look as last saved, or null when none was.</summary>
    Task<string?> GetAsync(CancellationToken cancellationToken);

    Task SaveAsync(string lookJson, CancellationToken cancellationToken);
}

/// <summary>
/// Where the sign-in page's pictures are kept: the host's (a picture store, AbpCluster.Storage). The default keeps none, so
/// a site's look is words and colours until its host gives this.
/// </summary>
public interface ISignInPictures
{
    /// <summary>
    /// Keeps an uploaded picture, at most <paramref name="maxBytes"/>, and gives its file name: a name Guard can send in a
    /// URL (letters, digits, dot, dash, underscore). Refuses (a <see cref="UserFriendlyException"/>) a picture it doesn't
    /// take, such as one that isn't a PNG, JPEG or WebP image.
    /// </summary>
    Task<string> SaveAsync(Stream content, Guid uploadedBy, int maxBytes, CancellationToken cancellationToken);

    /// <summary>Whether the picture is still kept, so a look may name it.</summary>
    Task<bool> ExistsAsync(string file, CancellationToken cancellationToken);

    /// <summary>The picture, or null.</summary>
    Task<SignInPicture?> GetAsync(string file, CancellationToken cancellationToken);

    /// <summary>The host's own photo, shown until an admin picks one (a file name <see cref="GetAsync"/> answers); null for none.</summary>
    string? DefaultImage { get; }

    /// <summary>
    /// Where an admin sees an uploaded picture before a look names it: the host's own address, behind sign-in. Null by
    /// default; the sign-in page's open address serves only what the look names.
    /// </summary>
    string? PreviewUrl(string file) => null;
}

/// <summary>The sign-in look's choices and limits.</summary>
public static partial class SignInLooks
{
    public const string Split = "split";
    public const string Card = "card";
    public const string Plain = "plain";
    public const string Start = "start";
    public const string End = "end";

    public static readonly IReadOnlyList<string> Layouts = [Split, Card, Plain];
    public static readonly IReadOnlyList<string> Sides = [Start, End];

    /// <summary>The address the sign-in page takes its pictures from, open to anyone.</summary>
    public const string ImagePrefix = "/api/guard/sign-in/images/";

    /// <summary>A photo fills half the screen or all of it, so it may be bigger than a person's picture; a logo may not.</summary>
    public const int MaxImageBytes = 3 * 1024 * 1024;
    public const int MaxLogoBytes = 1024 * 1024;
    public const int MaxHeadline = 80;
    public const int MaxMessage = 240;

    private const int TimeoutMilliseconds = 1000;

    /// <summary>The look of a site whose admins haven't saved one: the form on a centred card, with the host's photo kept for a layout that shows one.</summary>
    public static SignInLookInput Default { get; } = new(Plain, End, null, 50, 50, null, [], []);

    /// <summary>
    /// The look checked and tidied: a known layout and side, the focus inside the picture, pictures named as a URL may
    /// carry them, and texts by language trimmed, empty ones dropped, each within its length. Refused with what's wrong.
    /// Whether the pictures are still kept is the store's to say.
    /// </summary>
    public static SignInLookInput Checked(SignInLookInput input)
    {
        string layout = (input.Layout ?? "").Trim().ToLowerInvariant();
        if (!Layouts.Contains(layout))
        {
            throw new UserFriendlyException("The sign-in page's layout is split, card or plain.");
        }

        string side = (input.ImageSide ?? "").Trim().ToLowerInvariant();
        if (!Sides.Contains(side))
        {
            throw new UserFriendlyException("The image is on the start or the end side.");
        }

        if (input.FocusX is < 0 or > 100 || input.FocusY is < 0 or > 100)
        {
            throw new UserFriendlyException("The image's focus is a point inside it, 0 to 100 across and down.");
        }

        return new SignInLookInput(layout, side, PictureName(input.Image, "image"), input.FocusX, input.FocusY, PictureName(input.Logo, "logo"),
            Texts(input.Headline, MaxHeadline, "headline"), Texts(input.Message, MaxMessage, "line under the headline"),
            Colour(input.Color, "brand colour"), Colour(input.Background, "background"));
    }

    /// <summary>Whether a name is one a picture may have: what a URL carries as it is, with no way out of its folder.</summary>
    public static bool IsPictureName(string file) => PictureFile().IsMatch(file) && !file.Contains("..", StringComparison.Ordinal);

    /// <summary>A colour as #rrggbb in small letters; empty is none (the host's own).</summary>
    private static string? Colour(string? value, string what)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string colour = value.Trim().ToLowerInvariant();
        return HexColour().IsMatch(colour) ? colour : throw new UserFriendlyException($"The {what} is a colour written #rrggbb, such as #1c30b2.");
    }

    private static string? PictureName(string? file, string what)
    {
        if (string.IsNullOrWhiteSpace(file))
        {
            return null;
        }

        string name = file.Trim();
        return IsPictureName(name) ? name : throw new UserFriendlyException($"The {what} is a picture uploaded for the sign-in page.");
    }

    private static Dictionary<string, string> Texts(Dictionary<string, string>? texts, int max, string what)
    {
        Dictionary<string, string> kept = new(StringComparer.Ordinal);
        foreach ((string language, string text) in texts ?? [])
        {
            string code = (language ?? "").Trim().ToLowerInvariant();
            if (!LanguageCode().IsMatch(code))
            {
                throw new UserFriendlyException($"\"{language}\" isn't a language code.");
            }

            string value = (text ?? "").Trim();
            if (value.Length == 0)
            {
                continue;
            }

            if (value.Length > max)
            {
                throw new UserFriendlyException($"The {what} is at most {max} characters.");
            }

            kept[code] = value;
        }

        return kept;
    }

    [GeneratedRegex("^#[0-9a-f]{6}$", RegexOptions.None, TimeoutMilliseconds)]
    private static partial Regex HexColour();

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", RegexOptions.None, TimeoutMilliseconds)]
    private static partial Regex PictureFile();

    [GeneratedRegex("^[a-z]{2,3}(-[a-z0-9]{2,8})?$", RegexOptions.None, TimeoutMilliseconds)]
    private static partial Regex LanguageCode();
}

/// <summary>The default: the look in Guard's own table (<c>guard.sign_in_look</c>), one row for the site.</summary>
public sealed class GuardSignInLookStore(GuardDb guardDb) : ISignInLookStore
{
    public Task<string?> GetAsync(CancellationToken cancellationToken) => guardDb.RunAsync(db =>
        db.SignInLooks.AsNoTracking().Where(r => r.Id == SignInLookRecord.SiteId).Select(r => r.LookJson).FirstOrDefaultAsync(cancellationToken),
        cancellationToken: cancellationToken);

    public Task SaveAsync(string lookJson, CancellationToken cancellationToken) => guardDb.RunAsync(async db =>
    {
        SignInLookRecord? row = await db.SignInLooks.FirstOrDefaultAsync(r => r.Id == SignInLookRecord.SiteId, cancellationToken);
        if (row is null)
        {
            row = new SignInLookRecord(SignInLookRecord.SiteId);
            db.SignInLooks.Add(row);
        }

        row.LookJson = lookJson;
        row.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(cancellationToken);
    }, requiresNew: true, cancellationToken);
}

/// <summary>The default: no pictures kept, so a look is words and colours until the host gives <see cref="ISignInPictures"/>.</summary>
public sealed class NoSignInPictures : ISignInPictures
{
    public Task<string> SaveAsync(Stream content, Guid uploadedBy, int maxBytes, CancellationToken cancellationToken) =>
        throw new UserFriendlyException("This site keeps no pictures for the sign-in page.");

    public Task<bool> ExistsAsync(string file, CancellationToken cancellationToken) => Task.FromResult(false);

    public Task<SignInPicture?> GetAsync(string file, CancellationToken cancellationToken) => Task.FromResult<SignInPicture?>(null);

    public string? DefaultImage => null;
}

/// <summary>
/// The sign-in look: anyone reads it and the pictures it names, since the page shows them before anyone signs in; a site's
/// admins change it and upload its pictures. A look Guard can't read (written by a later version, or by hand) shows the
/// default until it's saved again.
/// </summary>
public sealed class SignInLookService(ISignInLookStore store, ISignInPictures pictures) : ITransientDependency
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async Task<SignInLookDto> GetAsync(CancellationToken cancellationToken) => Shown(await LookAsync(cancellationToken));

    public async Task<SignInLookDto> SaveAsync(SignInLookInput input, CancellationToken cancellationToken)
    {
        SignInLookInput look = SignInLooks.Checked(input);
        foreach (string file in new[] { look.Image, look.Logo }.OfType<string>())
        {
            if (!await pictures.ExistsAsync(file, cancellationToken))
            {
                throw new UserFriendlyException("That picture isn't on this site any more; upload it again.");
            }
        }

        await store.SaveAsync(JsonSerializer.Serialize(look, Json), cancellationToken);
        return Shown(look);
    }

    /// <summary>Keeps an uploaded photo (at most 3 MB) or logo (at most 1 MB) and gives its file name; the look names it once saved.</summary>
    public async Task<SignInPictureDto> UploadAsync(Stream content, bool logo, Guid uploadedBy, CancellationToken cancellationToken)
    {
        string file = await pictures.SaveAsync(content, uploadedBy, logo ? SignInLooks.MaxLogoBytes : SignInLooks.MaxImageBytes, cancellationToken);
        return SignInLooks.IsPictureName(file) ? new SignInPictureDto(file, pictures.PreviewUrl(file))
            : throw new InvalidOperationException($"The host's ISignInPictures gave \"{file}\", which isn't a name a URL may carry as it is.");
    }

    /// <summary>
    /// A picture the sign-in page shows: the host's own photo, or the image or logo the look names. Null for any other, so
    /// the open address can't be used to read pictures people uploaded for other things.
    /// </summary>
    public async Task<SignInPicture?> PictureAsync(string file, CancellationToken cancellationToken)
    {
        if (!SignInLooks.IsPictureName(file))
        {
            return null;
        }

        if (file == pictures.DefaultImage)
        {
            return await pictures.GetAsync(file, cancellationToken);
        }

        SignInLookInput look = await LookAsync(cancellationToken);
        return file == look.Image || file == look.Logo ? await pictures.GetAsync(file, cancellationToken) : null;
    }

    /// <summary>Whether this file is the host's own photo, which an upgrade may change (so it's cached for a day, not a year).</summary>
    public bool IsDefaultImage(string file) => file == pictures.DefaultImage;

    private async Task<SignInLookInput> LookAsync(CancellationToken cancellationToken)
    {
        string? json = await store.GetAsync(cancellationToken);
        if (json is null)
        {
            return SignInLooks.Default;
        }

        try
        {
            return JsonSerializer.Deserialize<SignInLookInput>(json, Json) is { } stored ? SignInLooks.Checked(stored) : SignInLooks.Default;
        }
        catch (Exception e) when (e is JsonException or UserFriendlyException)
        {
            return SignInLooks.Default;
        }
    }

    private SignInLookDto Shown(SignInLookInput look)
    {
        string? image = look.Image ?? pictures.DefaultImage;
        return new SignInLookDto(
            look.Layout,
            look.ImageSide,
            look.Image,
            image is null ? null : SignInLooks.ImagePrefix + image,
            look.FocusX,
            look.FocusY,
            look.Logo,
            look.Logo is null ? null : SignInLooks.ImagePrefix + look.Logo,
            look.Headline ?? [],
            look.Message ?? [],
            look.Color,
            look.Background);
    }
}
