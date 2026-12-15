using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Core;

/// <summary>
/// The one place a test's name for people comes from: its declared name. A test that is one module is called by that module's
/// declared <see cref="ModuleDescriptor.DisplayName"/> (translated); a test that runs no module or several (keyboard, display,
/// pointer, DISM + SFC, the benchmark) by its <see cref="TestInfo.Title"/>. Pages, the QA certificate and links all name a test
/// through here, so the same test never shows under two names.
/// </summary>
public static class TestNames
{
    /// <summary>The declared name of module <paramref name="slug"/> (<see cref="ModuleSlugs"/>); the slug itself when no built-in module has it.</summary>
    public static string ForModule(string slug) =>
        Localization.CoreText.ModuleName(slug, BuiltInModules.Find(slug)?.DisplayName ?? slug);

    /// <summary>The declared name of <paramref name="test"/>: its single module's name, else its own title.</summary>
    public static string ForTest(TestInfo test)
    {
        ArgumentNullException.ThrowIfNull(test);
        return test.Modules is [var only] ? ForModule(only) : test.Title;
    }

    /// <summary>The declared name of the test with id <paramref name="testId"/> (<see cref="TestCatalog"/>), or of the module of that slug when the list has no such test.</summary>
    public static string ForTestId(string testId) =>
        TestCatalog.Find(testId) is { } test ? ForTest(test) : ForModule(testId);

    /// <summary>
    /// The declared name of the test that fills QA certificate row <paramref name="itemId"/> ("webcam", "smart", or a test id for a
    /// generic row); the id itself when no test fills it.
    /// </summary>
    public static string ForCertItem(string itemId) =>
        TestCatalog.FindByEffectiveCertItem(itemId) is { } test ? ForTest(test) : itemId;
}
