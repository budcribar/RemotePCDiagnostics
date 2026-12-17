namespace RemotePCDiagnostics.Core.Plans;

/// <summary>What a plan can unlock. Each feature's lowest plan is set in one place: <see cref="PlanFeatures.MinimumTier"/>.</summary>
public enum PlanFeature
{
    /// <summary>The checks the Store app can run in its sandbox (battery, displays, sound, USB, ...).</summary>
    SandboxChecks,
    /// <summary>The interactive tests (keyboard, display, speakers, webcam, ...).</summary>
    InteractiveTests,
    /// <summary>The automated stress tests (CPU, memory, disk speed, GPU, network).</summary>
    StressTests,
    /// <summary>Checks that need the Agent's full trust: crashes, Windows error log, drive health, services, drivers, updates, ...</summary>
    AgentChecks,
    /// <summary>One-click Windows repairs, updates and cleanup that run through the Agent.</summary>
    Repairs,
    /// <summary>One-click undo of the repairs (the Undo all panel).</summary>
    Undo,
    /// <summary>Past check and test results kept on the PC (the History page's results list).</summary>
    History,
    /// <summary>Live heat and fan speed: the temperatures page keeps refreshing on its own.</summary>
    LiveSensors,
    /// <summary>Early drive wear readings (SSD life used).</summary>
    DriveWear,
    /// <summary>Managing the PC from the web Portal.</summary>
    Portal,
    /// <summary>Scheduled checks and alerts while nobody has the app open.</summary>
    BackgroundWatching,
}

/// <summary>Whether a feature can be used on this PC now.</summary>
public enum PlanAccess
{
    /// <summary>The plan includes it. (It may still need the Agent to be running.)</summary>
    Unlocked,
    /// <summary>A higher plan includes it: show it with a lock and offer the $9 plan.</summary>
    Locked,
    /// <summary>Only the tech plans include it: leave it out of the Store app entirely.</summary>
    Hidden,
}

/// <summary>
/// The one table of which plan includes which feature, and which checks count as Agent checks. Change a feature's plan here and
/// every page follows.
/// </summary>
public static class PlanFeatures
{
    /// <summary>The lowest plan that includes <paramref name="feature"/>.</summary>
    public static PlanTier MinimumTier(PlanFeature feature) => feature switch
    {
        PlanFeature.SandboxChecks => PlanTier.Free,
        PlanFeature.InteractiveTests => PlanTier.Free,
        // Open question: stress tests run in the sandbox today, so they stay free until a plan is picked for them.
        PlanFeature.StressTests => PlanTier.Free,
        PlanFeature.AgentChecks => PlanTier.Home,
        PlanFeature.Repairs => PlanTier.Home,
        PlanFeature.Undo => PlanTier.Home,
        PlanFeature.History => PlanTier.Bench,
        PlanFeature.LiveSensors => PlanTier.Bench,
        PlanFeature.DriveWear => PlanTier.Bench,
        PlanFeature.Portal => PlanTier.Bench,
        // Open question: background watching needs the Portal's schedules, so it goes with the tech plans for now.
        PlanFeature.BackgroundWatching => PlanTier.Bench,
        _ => PlanTier.Bench,
    };

    /// <summary>True when <paramref name="tier"/> includes <paramref name="feature"/>.</summary>
    public static bool Includes(PlanTier tier, PlanFeature feature) => tier >= MinimumTier(feature);

    /// <summary>
    /// What a PC on <paramref name="tier"/> sees of <paramref name="feature"/>. Features only the tech plans include are hidden in the
    /// Store app rather than shown locked, so a home user is only ever offered the $9 plan.
    /// </summary>
    public static PlanAccess Access(PlanTier tier, PlanFeature feature, bool storeApp)
    {
        if (Includes(tier, feature)) return PlanAccess.Unlocked;
        return storeApp && MinimumTier(feature) >= PlanTier.Bench ? PlanAccess.Hidden : PlanAccess.Locked;
    }

    /// <summary>
    /// Checks that only give a true answer with the Agent's full trust, found by running each check in the Store sandbox (Dec 16):
    /// they fail, or in the case of Device Manager give a false all-clear, without it. "Large files &amp; folders" (DiskSpace) also failed
    /// there, but from a path bug in the sandbox rather than a need for the Agent, so it stays free.
    /// </summary>
    public static IReadOnlySet<string> AgentCheckSlugs { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ModuleSlugs.Crashes,
        ModuleSlugs.EventLog,
        ModuleSlugs.DriveHealth,
        ModuleSlugs.Services,
        ModuleSlugs.DeviceDrivers,
        ModuleSlugs.DeviceSensors,
        ModuleSlugs.Programs,
    };

    /// <summary>
    /// The feature that a check or test belongs to: an Agent check when it needs the Agent (<paramref name="requiresAgent"/>, from the
    /// module catalog) or is in <see cref="AgentCheckSlugs"/>; otherwise a stress test, an interactive test or a sandbox check.
    /// </summary>
    public static PlanFeature ForModule(string? slug, bool requiresAgent, ModuleKind kind = ModuleKind.Check, string? page = null)
    {
        if (requiresAgent || (slug is not null && AgentCheckSlugs.Contains(slug))) return PlanFeature.AgentChecks;
        if (kind == ModuleKind.StressTest) return PlanFeature.StressTests;
        if (string.Equals(page, "interactive", StringComparison.OrdinalIgnoreCase)) return PlanFeature.InteractiveTests;
        return PlanFeature.SandboxChecks;
    }
}
