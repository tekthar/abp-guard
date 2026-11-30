using Volo.Abp.Domain.Entities;

namespace AbpGuard.Domain;

/// <summary>
/// How the sign-in page looks, one row for the site (0.16.0): the look as <see cref="SignInLookInput"/> writes it. Kept by
/// <see cref="GuardSignInLookStore"/>, the default; a host that keeps the look itself gives its own
/// <see cref="ISignInLookStore"/> and leaves this table empty.
/// </summary>
public class SignInLookRecord : Entity<Guid>
{
    public static readonly Guid SiteId = Guid.Parse("00000000-0000-0000-0000-00000000c002");

    protected SignInLookRecord()
    {
    }

    public SignInLookRecord(Guid id) : base(id)
    {
    }

    public string LookJson { get; set; } = "{}";

    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}
