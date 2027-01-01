using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Optimizations;

namespace RemotePCDiagnostics.Core.Startup;

/// <summary>
/// Uninstalls a preinstalled extra from the Startup apps &amp; bloatware check (<see cref="RemediationKind.UninstallProgram"/>, whose target is the
/// id of a program in <see cref="AppRemoval.Programs"/>). Only programs known to have a silent uninstaller are on that list; for the
/// others the check opens Windows' own list of installed apps.
/// </summary>
public static class StartupUninstall
{
    public static string NotAllowed => Localization.CoreText.L("Core.Startup.UninstallNotAllowed");
    public const string InstalledAppsUri = "ms-settings:appsfeatures";

    /// <summary>Text that says a startup entry belongs to a program: part of its name, command or place.</summary>
    private static readonly IReadOnlyList<(string ProgramId, string[] Marks)> EntryMarks =
    [
        ("mcafee-webadvisor", ["WebAdvisor"]),
        ("lenovo-now", ["LenovoNow", "Lenovo Now"]),
        ("powerengage", ["PowerENGAGE"]),
        ("dell-supportassist", ["SupportAssist"]),
        ("dell-digital-delivery", ["Dell Digital Delivery", "DellDigitalDelivery"]),
        ("dell-customer-connect", ["Dell Customer Connect", "DellCustomerConnect"]),
        ("hp-touchpoint", ["TouchpointAnalytics", "Touchpoint Analytics"]),
        ("hp-support-assistant", ["HP Support Assistant", "HPSupportAssistant", "HP Support Framework", "HPSupportSolutionsFramework"]),
        ("hp-jumpstart", ["HP JumpStart", "HPJumpStart"]),
    ];

    /// <summary>The program a startup entry belongs to, when it's installed with an uninstaller this app can run silently; null otherwise.</summary>
    public static RemovableProgram? For(IReadOnlyList<UninstallEntry> installed, params ReadOnlySpan<string> texts)
    {
        foreach (var (id, marks) in EntryMarks)
            foreach (var text in texts)
                if (marks.Any(m => text.Contains(m, StringComparison.OrdinalIgnoreCase)))
                    return AppRemoval.ProgramById(id) is { } p && installed.Any(e => AppRemoval.CommandFor(p, e) is not null) ? p : null;
        return null;
    }

    public static RemediationPlan Plan(AreaAction action, string? adminNote) =>
        AppRemoval.ProgramById(action.Target) is not { } p
            ? new(action, action.ButtonText, "", NotAllowed, NotAllowed, Allowed: false)
            : new(action, $"Uninstall {p.Label}?", p.What,
                $"Runs {p.Label}'s own uninstaller without showing its windows, then checks that it's gone. You lose: {p.Lose} "
                + $"Undo can't bring it back. {AppRemoval.VendorGetBack(p.ReinstallFrom)}", adminNote, true);

    public static async Task<RemediationResult> RunAsync(IMemorySystem? sys, string target, Action<string> log, CancellationToken ct)
    {
        if (AppRemoval.ProgramById(target) is not { } p) return new(false, NotAllowed);
        if (sys is null) return new(false, "Programs can't be uninstalled here.");
        if (await Task.Run(sys.ReadRemovableApps, ct).ConfigureAwait(false) is not { } info) return new(false, Localization.CoreText.L("Core.Startup.UninstallReadFailed"));
        var entries = info.Programs.Where(e => AppRemoval.CommandFor(p, e) is not null).ToList();
        if (entries.Count == 0) return new(false, $"{p.Label} is no longer installed.");

        var (removed, failed, error) = await ProgramUninstaller.RunAsync(sys, p, entries, log, null, ct).ConfigureAwait(false);
        if (removed.Count == 0)
            return new(false, $"{p.Label} is still installed. {error ?? "Its uninstaller ran but didn't remove it."} Someone at the PC can uninstall it in Settings > Apps > Installed apps.");
        return new(true, $"{string.Join(" and ", removed.Select(e => e.DisplayName).Distinct(StringComparer.OrdinalIgnoreCase))} uninstalled."
            + (failed.Count > 0 ? $" {string.Join(" and ", failed)} couldn't be uninstalled." : "") + $" {AppRemoval.VendorGetBack(p.ReinstallFrom)}",
            FreedDiskBytes: removed.Sum(e => e.SizeBytes ?? 0));
    }
}
