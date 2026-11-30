namespace AbpGuard.Domain;

/// <summary>
/// One of the site's own secret keys, by what it's for, kept under Data Protection (0.17.0, <see cref="GuardSiteKeys"/>):
/// the proof of work's, say. Made by the first server that needs it, read by the others.
/// </summary>
public class GuardSiteKey
{
    public string Name { get; set; } = "";

    public string Protected { get; set; } = "";

    public DateTime CreatedAt { get; set; }
}
