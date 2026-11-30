using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

namespace AbpGuard.Host.Tests;

/// <summary>
/// The sign-in look over HTTP (0.16.0): anyone reads it and the pictures it names, an admin saves it and uploads its
/// pictures (as the host keeps them), and nothing else is open.
/// </summary>
public sealed partial class GuardAloneTests
{
    [Fact]
    public async Task Anyone_reads_the_sign_in_look_an_admin_sets_it_and_only_its_pictures_are_open()
    {
        await using WebApplicationFactory<Program> host = _factory!.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.Replace(ServiceDescriptor.Singleton<ISignInPictures, HostPictures>())));
        HttpClient Make() => host.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true, AllowAutoRedirect = false });
        HttpClient visitor = Make();

        // Before an admin saves one: the default, with the host's photo, open to anyone.
        using (JsonDocument look = JsonDocument.Parse(await visitor.GetStringAsync("/api/guard/sign-in/look")))
        {
            Assert.Equal("plain", look.RootElement.GetProperty("layout").GetString());
            Assert.Equal("/api/guard/sign-in/images/host.webp", look.RootElement.GetProperty("imageUrl").GetString());
        }

        HttpResponseMessage hostPhoto = await visitor.GetAsync("/api/guard/sign-in/images/host.webp");
        Assert.Equal(HttpStatusCode.OK, hostPhoto.StatusCode);
        Assert.Equal("image/webp", hostPhoto.Content.Headers.ContentType?.MediaType);
        Assert.Equal("nosniff", hostPhoto.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Contains("max-age=86400", hostPhoto.Headers.CacheControl?.ToString(), StringComparison.Ordinal);

        // A visitor changes nothing.
        Assert.NotEqual(HttpStatusCode.OK, (await visitor.PutAsJsonAsync("/api/guard/sign-in/look", new { layout = "split", imageSide = "end", focusX = 50, focusY = 50 })).StatusCode);

        // An admin uploads a photo: kept by the host, not open until the look names it.
        HttpClient admin = Make();
        string csrf = await SignInAsync(admin, "admin", AdminPassword);
        using MultipartFormDataContent form = new();
        ByteArrayContent bytes = new([9, 9, 9]);
        bytes.Headers.ContentType = new MediaTypeHeaderValue("image/png");
        form.Add(bytes, "file", "photo.png");
        using HttpRequestMessage upload = new(HttpMethod.Post, "/api/guard/sign-in/images?logo=false") { Content = form };
        upload.Headers.Add(CsrfHeader, csrf);
        HttpResponseMessage uploaded = await admin.SendAsync(upload);
        Assert.Equal(HttpStatusCode.OK, uploaded.StatusCode);
        using (JsonDocument picture = JsonDocument.Parse(await uploaded.Content.ReadAsStringAsync()))
        {
            Assert.Equal("uploaded.png", picture.RootElement.GetProperty("file").GetString());
            Assert.Equal("/private/uploaded.png", picture.RootElement.GetProperty("previewUrl").GetString());
        }

        Assert.Equal(HttpStatusCode.NotFound, (await visitor.GetAsync("/api/guard/sign-in/images/uploaded.png")).StatusCode);

        // Saved, tidied, and the photo it names is open; another picture and a path out of the folder never are.
        HttpResponseMessage saved = await SendAsync(admin, csrf, HttpMethod.Put, "/api/guard/sign-in/look", new
        {
            layout = " Split ",
            imageSide = "start",
            image = "uploaded.png",
            focusX = 30,
            focusY = 60,
            headline = new Dictionary<string, string> { ["en"] = "  Welcome  " },
        });
        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        using (JsonDocument look = JsonDocument.Parse(await visitor.GetStringAsync("/api/guard/sign-in/look")))
        {
            Assert.Equal(("split", "start", "Welcome"), (look.RootElement.GetProperty("layout").GetString(), look.RootElement.GetProperty("imageSide").GetString(),
                look.RootElement.GetProperty("headline").GetProperty("en").GetString()));
            Assert.Equal("/api/guard/sign-in/images/uploaded.png", look.RootElement.GetProperty("imageUrl").GetString());
        }

        HttpResponseMessage named = await visitor.GetAsync("/api/guard/sign-in/images/uploaded.png");
        Assert.Equal(HttpStatusCode.OK, named.StatusCode);
        Assert.Contains("immutable", named.Headers.CacheControl?.ToString(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NotFound, (await visitor.GetAsync("/api/guard/sign-in/images/secret.png")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await visitor.GetAsync("/api/guard/sign-in/images/..%2Fhost.webp")).StatusCode);

        // A look naming a picture the host no longer keeps is refused, and the saved one stays.
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(admin, csrf, HttpMethod.Put, "/api/guard/sign-in/look",
            new { layout = "split", imageSide = "end", image = "gone.png", focusX = 50, focusY = 50 })).StatusCode);
        Assert.Contains("uploaded.png", await visitor.GetStringAsync("/api/guard/sign-in/look"), StringComparison.Ordinal);
    }

    /// <summary>The host's pictures for the test: its own photo, and whatever is uploaded, under one name.</summary>
    private sealed class HostPictures : ISignInPictures
    {
        private readonly HashSet<string> _kept = ["host.webp"];

        public Task<string> SaveAsync(Stream content, Guid uploadedBy, int maxBytes, CancellationToken cancellationToken)
        {
            lock (_kept)
            {
                _kept.Add("uploaded.png");
            }

            return Task.FromResult("uploaded.png");
        }

        public Task<bool> ExistsAsync(string file, CancellationToken cancellationToken)
        {
            lock (_kept)
            {
                return Task.FromResult(_kept.Contains(file));
            }
        }

        public async Task<SignInPicture?> GetAsync(string file, CancellationToken cancellationToken) =>
            await ExistsAsync(file, cancellationToken) ? new SignInPicture([1, 2, 3], file.EndsWith(".webp", StringComparison.Ordinal) ? "image/webp" : "image/png") : null;

        public string? DefaultImage => "host.webp";

        public string? PreviewUrl(string file) => "/private/" + file;
    }
}
