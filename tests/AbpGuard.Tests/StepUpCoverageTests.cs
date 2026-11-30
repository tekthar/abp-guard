using System.Reflection;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.Routing;
using AbpGuard.Acting;
using AbpGuard.Controllers;

namespace AbpGuard.Tests;

/// <summary>
/// An admin's changes ask for the password again: every action that changes something, behind the Admin
/// policy or on accounts, has [StepUp], unless it's one of the few below and says why.
/// </summary>
public class StepUpCoverageTests
{
    /// <summary>The actions that change something without a step-up, and why that's right.</summary>
    private static readonly Dictionary<string, string> Without = new()
    {
        ["AccountsController.PreviewMerge"] = "reads only: what a merge would move",
        ["RolesController.Validate"] = "reads only: whether a rule is valid",
        ["DirectoriesController.Sync"] = "brings a directory's own users in, as its schedule does",
        ["DirectoriesController.Test"] = "tries the connection, changes nothing",
        ["DirectoriesController.TestLogin"] = "tries a sign-in against the directory, changes nothing",
        ["TokensController.Revoke"] = "takes access away: an admin stopping a leaked token mustn't be slowed",
        ["ServiceAccountsController.RevokeToken"] = "takes access away, as above",
        ["ServiceClientsController.EndPreviousSecret"] = "takes access away: the old secret stops, as above",
        ["ServiceClientsController.Lock"] = "takes access away: a hold stops the client's tokens, as above",
        ["ServiceClientsController.Delete"] = "takes access away, as above",
        ["OAuthAppsController.Delete"] = "takes access away, as above",
        ["ErasuresController.PreviewOutside"] = "reads only: what erasing an address would do",
        ["SecurityFeedController.Send"] = "sends what's waiting to the address already set, as the feed's worker does each minute",
        ["SecurityAlertsController.Check"] = "checks the log for alerts, as its worker does every five minutes",
        ["SignInLookController.Upload"] = "keeps a picture no one sees until a look names it, and saving the look asks",
    };

    private static readonly Type[] AlwaysChecked = [typeof(AccountsController), typeof(MergesController), typeof(ScopeMembersController)];

    [Fact]
    public void Every_admin_change_asks_for_a_step_up_or_says_why_not()
    {
        List<string> missing = [];
        List<string> seen = [];
        foreach (Type controller in typeof(AbpGuardHttpApiModule).Assembly.GetTypes().Where(t => t.IsClass && !t.IsAbstract && t.Name.EndsWith("Controller", StringComparison.Ordinal)))
        {
            bool adminClass = IsAdmin(controller);
            foreach (MethodInfo action in controller.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
            {
                bool changes = action.GetCustomAttributes<HttpMethodAttribute>().Any(h => h.HttpMethods.Any(m => m is not "GET" and not "HEAD"));
                if (!changes || !(adminClass || IsAdmin(action) || AlwaysChecked.Contains(controller)))
                {
                    continue;
                }

                string name = $"{controller.Name}.{action.Name}";
                seen.Add(name);
                if (action.GetCustomAttribute<StepUpAttribute>() is null && !Without.ContainsKey(name))
                {
                    missing.Add(name);
                }
            }
        }

        Assert.True(missing.Count == 0, "No [StepUp] and not in the list of exceptions: " + string.Join(", ", missing));
        Assert.Empty(Without.Keys.Except(seen)); // an exception for an action that's gone or renamed goes too
    }

    [Fact]
    public void Every_mark_of_Guards_names_one_of_its_categories()
    {
        HashSet<string> known = [.. typeof(StepUpCategories).GetFields(BindingFlags.Public | BindingFlags.Static).Where(f => f.IsLiteral).Select(f => (string)f.GetRawConstantValue()!)];
        List<string> unnamed = [];
        foreach (Type controller in typeof(AbpGuardHttpApiModule).Assembly.GetTypes().Where(t => t.IsClass && !t.IsAbstract && t.Name.EndsWith("Controller", StringComparison.Ordinal)))
        {
            foreach (MethodInfo action in controller.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
            {
                if (action.GetCustomAttribute<StepUpAttribute>() is { } mark && (mark.Category is null || !known.Contains(mark.Category)))
                {
                    unnamed.Add($"{controller.Name}.{action.Name}");
                }
            }
        }

        Assert.True(unnamed.Count == 0, "A step-up mark without one of Guard's categories: " + string.Join(", ", unnamed));
    }

    [Theory]
    [InlineData(null, "plugins", true)]
    [InlineData("", "roles", true)]
    [InlineData(null, "factors", false)]
    [InlineData("roles, plugins", "roles", true)]
    [InlineData("roles, plugins", "security", false)]
    [InlineData("publishing,signing-keys", "Publishing", true)]
    [InlineData("*", "anything", true)]
    [InlineData("*", null, true)]
    [InlineData("none", "roles", false)]
    [InlineData(null, null, false)]
    public void The_operator_says_which_categories_are_strong(string? setting, string? category, bool strong) =>
        Assert.Equal(strong, StepUpStrongCategories.Parse(setting).Includes(category));

    private static bool IsAdmin(MemberInfo member) => member.GetCustomAttributes<AuthorizeAttribute>().Any(a => a.Policy == GuardPolicies.Admin);
}
