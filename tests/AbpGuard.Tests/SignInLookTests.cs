using Volo.Abp;
using Xunit;

namespace AbpGuard.Tests;

/// <summary>The sign-in page's look (0.16.0): what an admin may set, and which pictures anyone may read.</summary>
public class SignInLookTests
{
    private const string Photo = "a1b2c3.webp";

    [Fact]
    public void A_look_is_tidied_texts_trimmed_and_empty_ones_dropped()
    {
        SignInLookInput look = SignInLooks.Checked(new(" Card ", "START", Photo, 30, 70, null,
            new() { ["en"] = "  Welcome back  ", ["AR"] = "أهلًا بعودتك", ["fr"] = "   " },
            new() { ["en"] = "Sign in to plan the week." }));

        Assert.Equal(("card", "start", Photo, 30, 70), (look.Layout, look.ImageSide, look.Image, look.FocusX, look.FocusY));
        Assert.Equal(new Dictionary<string, string> { ["en"] = "Welcome back", ["ar"] = "أهلًا بعودتك" }, look.Headline);
        Assert.Equal("Sign in to plan the week.", look.Message!["en"]);
        Assert.Null(SignInLooks.Checked(look with { Image = "  " }).Image);
    }

    [Theory]
    [InlineData("grid", "end", 50, 50, null, "layout")]
    [InlineData("split", "left", 50, 50, null, "start or the end")]
    [InlineData("split", "end", 101, 50, null, "focus")]
    [InlineData("split", "end", 50, -1, null, "focus")]
    [InlineData("split", "end", 50, 50, "../appsettings.json", "uploaded")]
    [InlineData("split", "end", 50, 50, "a/b.png", "uploaded")]
    [InlineData("split", "end", 50, 50, "a..b.png", "uploaded")]
    [InlineData("split", "end", 50, 50, ".hidden.png", "uploaded")]
    public void A_look_is_refused_with_what_is_wrong(string layout, string side, int x, int y, string? image, string says)
    {
        UserFriendlyException e = Assert.Throws<UserFriendlyException>(() => SignInLooks.Checked(new(layout, side, image, x, y, null, null, null)));
        Assert.Contains(says, e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Colours_are_hex_in_small_letters_and_empty_is_the_hosts_own()
    {
        SignInLookInput look = SignInLooks.Checked(SignInLooks.Default with { Color = " #0B6E4F ", Background = "#122056" });
        Assert.Equal(("#0b6e4f", "#122056"), (look.Color, look.Background));
        Assert.Null(SignInLooks.Checked(SignInLooks.Default with { Color = "  " }).Color);
        Assert.Null(SignInLooks.Default.Color);
        foreach (string bad in new[] { "red", "#fff", "#12345g", "0b6e4f", "#0b6e4f; background: url(x)" })
        {
            Assert.Contains("#rrggbb", Assert.Throws<UserFriendlyException>(() => SignInLooks.Checked(SignInLooks.Default with { Background = bad })).Message,
                StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Texts_are_by_language_code_and_within_their_length()
    {
        Assert.Contains("language code", Assert.Throws<UserFriendlyException>(() =>
            SignInLooks.Checked(SignInLooks.Default with { Headline = new() { ["English"] = "Hi" } })).Message, StringComparison.Ordinal);
        Assert.Contains("80", Assert.Throws<UserFriendlyException>(() =>
            SignInLooks.Checked(SignInLooks.Default with { Headline = new() { ["en"] = new string('x', 81) } })).Message, StringComparison.Ordinal);
        Assert.Equal("pt-br", SignInLooks.Checked(SignInLooks.Default with { Message = new() { ["pt-BR"] = "Olá" } }).Message!.Keys.Single());
    }

    [Fact]
    public async Task Only_the_hosts_photo_and_what_the_look_names_are_open_and_a_look_it_cant_read_is_the_default()
    {
        MemoryLook store = new();
        Pictures pictures = new();
        SignInLookService looks = new(store, pictures);

        // Nothing saved: the default, with the host's photo.
        SignInLookDto shown = await looks.GetAsync(default);
        Assert.Equal((SignInLooks.Plain, SignInLooks.ImagePrefix + "host.webp", (string?)null), (shown.Layout, shown.ImageUrl, shown.LogoUrl));
        Assert.NotNull(await looks.PictureAsync("host.webp", default));
        Assert.True(looks.IsDefaultImage("host.webp"));

        // An upload is open only once the look names it; a name a URL can't carry never reaches the store.
        Assert.Equal(new SignInPictureDto("up.png", "/private/up.png"), await looks.UploadAsync(new MemoryStream([1]), logo: false, Guid.NewGuid(), default));
        Assert.Null(await looks.PictureAsync("up.png", default));
        await looks.SaveAsync(SignInLooks.Default with { Layout = "split", Image = "up.png" }, default);
        Assert.NotNull(await looks.PictureAsync("up.png", default));
        Assert.Null(await looks.PictureAsync("other.png", default));
        Assert.Null(await looks.PictureAsync("../host.webp", default));
        Assert.Equal(SignInLooks.ImagePrefix + "up.png", (await looks.GetAsync(default)).ImageUrl);

        // A picture no longer kept can't be named; a stored look that doesn't read is the default.
        Assert.Contains("upload it again", (await Assert.ThrowsAsync<UserFriendlyException>(() =>
            looks.SaveAsync(SignInLooks.Default with { Logo = "gone.png" }, default))).Message, StringComparison.Ordinal);
        store.Json = """{"layout":"zigzag"}""";
        Assert.Equal(SignInLooks.Plain, (await looks.GetAsync(default)).Layout);
    }

    [Fact]
    public async Task Without_the_hosts_pictures_a_look_is_words_and_colours()
    {
        SignInLookService looks = new(new MemoryLook(), new NoSignInPictures());
        Assert.Null((await looks.GetAsync(default)).ImageUrl);
        Assert.Contains("no pictures", (await Assert.ThrowsAsync<UserFriendlyException>(() =>
            looks.UploadAsync(new MemoryStream([1]), logo: true, Guid.NewGuid(), default))).Message, StringComparison.Ordinal);
    }

    private sealed class MemoryLook : ISignInLookStore
    {
        public string? Json { get; set; }

        public Task<string?> GetAsync(CancellationToken cancellationToken) => Task.FromResult(Json);

        public Task SaveAsync(string lookJson, CancellationToken cancellationToken)
        {
            Json = lookJson;
            return Task.CompletedTask;
        }
    }

    private sealed class Pictures : ISignInPictures
    {
        private readonly HashSet<string> _kept = ["host.webp"];

        public Task<string> SaveAsync(Stream content, Guid uploadedBy, int maxBytes, CancellationToken cancellationToken)
        {
            _kept.Add("up.png");
            return Task.FromResult("up.png");
        }

        public Task<bool> ExistsAsync(string file, CancellationToken cancellationToken) => Task.FromResult(_kept.Contains(file));

        public Task<SignInPicture?> GetAsync(string file, CancellationToken cancellationToken) =>
            Task.FromResult(_kept.Contains(file) ? new SignInPicture([1, 2, 3], "image/png") : null);

        public string? DefaultImage => "host.webp";

        public string? PreviewUrl(string file) => "/private/" + file;
    }
}
