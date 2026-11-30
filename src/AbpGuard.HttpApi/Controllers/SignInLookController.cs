using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using AbpGuard.Acting;
using Volo.Abp;

namespace AbpGuard.Controllers;

/// <summary>
/// How the sign-in page looks (0.16.0, docs/sign-in-look.md): anyone reads it and the pictures it names, since the page
/// shows them before anyone signs in; site admins change it and upload its pictures.
/// </summary>
[Route("api/guard/sign-in")]
public class SignInLookController(SignInLookService looks) : GuardControllerBase
{
    private const int MaxUpload = SignInLooks.MaxImageBytes + 64 * 1024;

    /// <summary>The look, with each picture's open address; the default when none was saved.</summary>
    [HttpGet("look")]
    [AllowAnonymous]
    public Task<SignInLookDto> Get(CancellationToken cancellationToken) => looks.GetAsync(cancellationToken);

    /// <summary>
    /// Saves the look, checked and tidied; the pictures it names must still be kept. It's what everyone sees before signing
    /// in, so it takes the security step-up: a borrowed session can't put words there that send people elsewhere.
    /// </summary>
    [HttpPut("look")]
    [Authorize(Policy = GuardPolicies.Admin)]
    [StepUp(StepUpCategories.Security)]
    public Task<SignInLookDto> Save([FromBody] SignInLookInput input, CancellationToken cancellationToken) => looks.SaveAsync(input, cancellationToken);

    /// <summary>A photo (<c>logo=false</c>, at most 3 MB) or a logo (at most 1 MB), as the host's pictures take them. Shown once the look names it.</summary>
    [HttpPost("images")]
    [Authorize(Policy = GuardPolicies.Admin)]
    [RequestSizeLimit(MaxUpload)]
    [RequestFormLimits(MultipartBodyLengthLimit = MaxUpload)]
    public async Task<SignInPictureDto> Upload(IFormFile file, [FromQuery] bool logo, CancellationToken cancellationToken)
    {
        int max = logo ? SignInLooks.MaxLogoBytes : SignInLooks.MaxImageBytes;
        if (file.Length > max)
        {
            throw new UserFriendlyException($"A {(logo ? "logo" : "photo")} is at most {max / (1024 * 1024)} MB.");
        }

        await using Stream content = file.OpenReadStream();
        return await looks.UploadAsync(content, logo, CurrentAccountId, cancellationToken);
    }

    /// <summary>
    /// The host's own photo, or a picture the look names; nothing else. Sent with its type and nothing a browser could run.
    /// A picture the look names is cached for a year (its name is the host's to make unique per content); the host's own
    /// photo for a day, as an upgrade may change it.
    /// </summary>
    [HttpGet("images/{file}")]
    [AllowAnonymous]
    public async Task<IActionResult> Image(string file, CancellationToken cancellationToken)
    {
        if (await looks.PictureAsync(file, cancellationToken) is not { } picture)
        {
            return NotFound();
        }

        Response.Headers.XContentTypeOptions = "nosniff";
        Response.Headers.ContentSecurityPolicy = "default-src 'none'; sandbox";
        Response.Headers.CacheControl = looks.IsDefaultImage(file) ? "public, max-age=86400" : "public, max-age=31536000, immutable";
        return File(picture.Bytes, picture.ContentType);
    }
}
