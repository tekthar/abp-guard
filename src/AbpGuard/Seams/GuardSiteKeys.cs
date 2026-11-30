using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AbpGuard.Data;

namespace AbpGuard;

/// <summary>
/// The site's own secret keys, by what each is for: the same on every server, so what one signs another checks (0.17.0).
/// The default keeps them in <c>guard.site_keys</c> under Data Protection; a host that keeps keys already gives its own,
/// so a key it made before stays the one in use.
/// </summary>
public interface IGuardSiteKeys
{
    /// <summary>The key with this name, 32 random bytes made the first time any server asks.</summary>
    Task<byte[]> KeyAsync(string name, CancellationToken cancellationToken);
}

/// <summary>The default: each key made once by the first server that needs it, written so a racing one finds it there.</summary>
public sealed class GuardSiteKeys(IServiceScopeFactory scopes, IDataProtectionProvider protection) : IGuardSiteKeys
{
    private readonly ConcurrentDictionary<string, byte[]> _known = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task<byte[]> KeyAsync(string name, CancellationToken cancellationToken)
    {
        if (_known.TryGetValue(name, out byte[]? known))
        {
            return known;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (_known.TryGetValue(name, out byte[]? meanwhile))
            {
                return meanwhile;
            }

            IDataProtector protector = protection.CreateProtector("AbpGuard.SiteKeys." + name);
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();
            string stored = await scope.ServiceProvider.GetRequiredService<Services.GuardDb>().RunAsync(async db =>
            {
                await db.Database.ExecuteSqlInterpolatedAsync($"""
                    INSERT INTO guard.site_keys ("Name", "Protected", "CreatedAt")
                    VALUES ({name}, {protector.Protect(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)))}, {DateTime.UtcNow})
                    ON CONFLICT ("Name") DO NOTHING
                    """, cancellationToken);
                return await db.SiteKeys.AsNoTracking().Where(k => k.Name == name).Select(k => k.Protected).FirstAsync(cancellationToken);
            }, requiresNew: true, cancellationToken);
            return _known[name] = Convert.FromBase64String(protector.Unprotect(stored));
        }
        finally
        {
            _gate.Release();
        }
    }
}
