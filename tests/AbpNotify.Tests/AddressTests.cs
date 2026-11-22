using System.Security.Cryptography;
using System.Text;
using AbpGuard;
using Microsoft.EntityFrameworkCore;
using Volo.Abp;

namespace AbpNotify.Tests;

/// <summary>
/// A code to verify a typed address: spent tries stay spent for the code's ten minutes, a person gets five an hour and
/// ten a day on a channel, a verified address keeps working until the new one is, the code is kept protected, and two
/// requests at once send one code.
/// </summary>
public class AddressTests
{
    private const string First = "+966500000000";
    private const string Second = "+966511111111";

    /// <summary>As if the last code was asked for two minutes ago, past the one-a-minute wait.</summary>
    private static Task AgeAsync(NotifyApp app, Guid person) => app.RunAsync(db =>
        db.ChannelAddresses.Where(a => a.AccountId == person).ExecuteUpdateAsync(u => u.SetProperty(a => a.UpdatedAt, a => a.UpdatedAt.AddMinutes(-2))));

    private static string LastCode(NotifyApp app) => (string)app.Messenger.Messages[^1].Model["code"]!;

    private static string Wrong(string code) => code == "000000" ? "111111" : "000000";

    [Fact]
    public async Task Spent_tries_stay_spent_until_the_codes_ten_minutes_end()
    {
        await using NotifyApp app = await NotifyApp.StartAsync();
        ChannelAddressBook book = app.Get<ChannelAddressBook>();
        Guid dana = app.People.Add("Dana");
        await book.StartAsync(dana, Sms.ChannelKey, First, default);
        string code = LastCode(app);
        for (int i = 0; i < 5; i++)
        {
            await Assert.ThrowsAsync<UserFriendlyException>(() => book.VerifyAsync(dana, Sms.ChannelKey, Wrong(code), default));
        }

        UserFriendlyException spent = await Assert.ThrowsAsync<UserFriendlyException>(() => book.VerifyAsync(dana, Sms.ChannelKey, code, default));
        Assert.Equal((GuardErrorCodes.TooManyRequests, "Too many wrong codes; ask for a new one in 10 minutes."), (spent.Code, spent.Message));

        await AgeAsync(app, dana);
        UserFriendlyException again = await Assert.ThrowsAsync<UserFriendlyException>(() => book.StartAsync(dana, Sms.ChannelKey, First, default));
        Assert.StartsWith("Too many wrong codes; ask for a new one in ", again.Message);
        Assert.Single(app.Messenger.Messages); // no new code was sent

        await app.RunAsync(db => db.ChannelAddresses.Where(a => a.AccountId == dana).ExecuteUpdateAsync(u => u.SetProperty(a => a.CodeExpiresAt, DateTime.UtcNow.AddMinutes(-1))));
        await book.StartAsync(dana, Sms.ChannelKey, First, default);
        Assert.True((await book.VerifyAsync(dana, Sms.ChannelKey, LastCode(app), default)).Single(c => c.Channel == Sms.ChannelKey).Verified);
    }

    [Fact]
    public async Task A_person_gets_five_codes_an_hour_on_a_channel()
    {
        await using NotifyApp app = await NotifyApp.StartAsync();
        ChannelAddressBook book = app.Get<ChannelAddressBook>();
        Guid dana = app.People.Add("Dana");
        for (int i = 0; i < 5; i++)
        {
            await book.StartAsync(dana, Sms.ChannelKey, $"+96650000000{i}", default);
            await AgeAsync(app, dana);
        }

        UserFriendlyException enough = await Assert.ThrowsAsync<UserFriendlyException>(() => book.StartAsync(dana, Sms.ChannelKey, "+966500000009", default));
        Assert.Equal(GuardErrorCodes.TooManyRequests, enough.Code);
        Assert.StartsWith("Enough codes were sent for now; ask for another in ", enough.Message);
        Assert.Equal(5, app.Messenger.Messages.Count);
        Assert.Equal(5, (await app.RunAsync(db => db.ChannelAddresses.SingleAsync(a => a.AccountId == dana))).CodesSentAt.Count);
    }

    [Fact]
    public async Task A_verified_address_keeps_working_until_the_new_one_is()
    {
        await using NotifyApp app = await NotifyApp.StartAsync();
        ChannelAddressBook book = app.Get<ChannelAddressBook>();
        Guid dana = app.People.Add("Dana");
        await book.StartAsync(dana, Sms.ChannelKey, First, default);
        await book.VerifyAsync(dana, Sms.ChannelKey, LastCode(app), default);
        await AgeAsync(app, dana);

        MyChannelDto changing = (await book.StartAsync(dana, Sms.ChannelKey, Second, default)).Single(c => c.Channel == Sms.ChannelKey);
        Assert.Equal((First, true, true, Second), (changing.Address, changing.Verified, changing.Pending, changing.PendingAddress));
        Assert.Equal(First, await book.AddressAsync(dana, Sms.ChannelKey)); // notices still go to the number that works
        Assert.Equal(NotifyRecipient.Address(Second), Assert.Single(app.Messenger.Messages[^1].To));

        MyChannelDto changed = (await book.VerifyAsync(dana, Sms.ChannelKey, LastCode(app), default)).Single(c => c.Channel == Sms.ChannelKey);
        Assert.Equal((Second, true, false, null), (changed.Address, changed.Verified, changed.Pending, changed.PendingAddress));
        Assert.Equal(Second, await book.AddressAsync(dana, Sms.ChannelKey));
    }

    [Fact]
    public async Task The_code_is_kept_protected_not_hashed()
    {
        await using NotifyApp app = await NotifyApp.StartAsync();
        Guid dana = app.People.Add("Dana");
        await app.Get<ChannelAddressBook>().StartAsync(dana, Sms.ChannelKey, First, default);
        string code = LastCode(app);

        string kept = await app.RunAsync(db => db.ChannelAddresses.Where(a => a.AccountId == dana).Select(a => a.CodeHash!).SingleAsync());
        Assert.DoesNotContain(code, kept);
        Assert.NotEqual(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{dana:N}:{code}"))), kept);
        Assert.True(kept.Length > 64);
    }

    [Fact]
    public async Task Two_requests_at_once_send_one_code()
    {
        await using NotifyApp app = await NotifyApp.StartAsync();
        ChannelAddressBook book = app.Get<ChannelAddressBook>();
        Guid dana = app.People.Add("Dana");

        Task<List<MyChannelDto>>[] asked = [book.StartAsync(dana, Sms.ChannelKey, First, default), book.StartAsync(dana, Sms.ChannelKey, First, default)];
        try
        {
            await Task.WhenAll(asked);
        }
        catch (UserFriendlyException)
        {
        }

        Assert.Equal(1, asked.Count(t => t.IsCompletedSuccessfully));
        UserFriendlyException refused = Assert.IsType<UserFriendlyException>(Assert.Single(asked, t => t.IsFaulted).Exception!.InnerException);
        Assert.Equal(GuardErrorCodes.TooManyRequests, refused.Code);
        Assert.Single(app.Messenger.Messages);
    }
}
