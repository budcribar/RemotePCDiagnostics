using System.Globalization;
using System.Text;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.History;

/// <param name="Action">What ran: a <see cref="MemoryActionType"/> or <see cref="RemediationKind"/> name (never display text), when recorded.</param>
/// <param name="Target">What it ran on, when recorded.</param>
public sealed record FixHistoryItem(
    DateTimeOffset TimeUtc,
    string Category,
    string Actor,
    bool Success,
    string Summary,
    string? ImpactBadge,
    string? Action = null,
    string? Target = null)
{
    /// <summary>Nothing was changed, on purpose (Windows skipped a new restore point): neither applied nor failed.</summary>
    public bool Skipped { get; init; }
    /// <summary>A change put back, not a fix: listed, but not counted as one.</summary>
    public bool Undo { get; init; }
    /// <summary>For an undo of several changes: what became of each.</summary>
    public IReadOnlyList<string> Details { get; init; } = [];
}

public sealed record FixDayGroup(
    DateOnly Date,
    string Label,
    IReadOnlyList<FixHistoryItem> Fixes,
    int AppliedCount,
    int FailedCount)
{
    /// <summary>The fixes, without the undos listed between them.</summary>
    public int FixCount => Fixes.Count(f => !f.Undo);
    public string CountText => FixCount == 1 ? "1 fix" : $"{FixCount} fixes";
}

public sealed record HistoryImpactSummary(
    long DiskReclaimedBytes,
    int TempFilesCleaned,
    long MemorySavedBytes,
    int MemoryFixesCount,
    int TotalFixesCount,
    int SuccessfulFixesCount,
    int UpdatesInstalledCount,
    int DevicesResetCount,
    int ServicesAdjustedCount,
    int AppsRemovedCount,
    int StorageFixesCount,
    int TotalRunsCount,
    int PassedRunsCount,
    int WarningRunsCount,
    int CriticalRunsCount,
    IReadOnlyList<FixHistoryItem> Fixes)
{
    public string DiskHeadline => DiskReclaimedBytes > 0 ? HardwareInventory.FormatBytes(DiskReclaimedBytes) : "0 B";
    public string DiskMeta => TempFilesCleaned > 0
        ? $"{TempFilesCleaned.ToString("N0", CultureInfo.InvariantCulture)} file(s) cleaned"
        : DiskReclaimedBytes > 0 ? Localization.CoreText.L("Core.History.DiskReclaimedMeta") : Localization.CoreText.L("Core.History.NoDiskCleanup");

    public string MemoryHeadline => MemorySavedBytes > 0 ? HardwareInventory.FormatBytes(MemorySavedBytes) : "0 B";
    public string MemoryMeta => MemoryFixesCount > 0
        ? $"{AreaModuleBase.Plural(MemoryFixesCount, "memory optimization")} applied"
        : Localization.CoreText.L("Core.History.NoMemoryActions");

    public string FixesHeadline => SuccessfulFixesCount == 1
        ? Localization.CoreText.L("History.FixesAppliedOne")
        : Localization.CoreText.L("History.FixesAppliedMany", SuccessfulFixesCount);
    public string FixesMeta
    {
        get
        {
            if (TotalFixesCount == 0) return Localization.CoreText.L("History.NoAutomatedFixes");
            var parts = new List<string>();
            if (UpdatesInstalledCount > 0) parts.Add(AreaModuleBase.Plural(UpdatesInstalledCount, "update"));
            if (DevicesResetCount > 0) parts.Add(AreaModuleBase.Plural(DevicesResetCount, "device reset"));
            if (ServicesAdjustedCount > 0) parts.Add(AreaModuleBase.Plural(ServicesAdjustedCount, "service action"));
            if (MemoryFixesCount > 0) parts.Add(AreaModuleBase.Plural(MemoryFixesCount, "memory fix", "memory fixes"));
            if (AppsRemovedCount > 0) parts.Add(AreaModuleBase.Plural(AppsRemovedCount, "app removal"));
            if (StorageFixesCount > 0) parts.Add(AreaModuleBase.Plural(StorageFixesCount, "storage fix", "storage fixes"));
            if (TempFilesCleaned > 0) parts.Add($"{TempFilesCleaned.ToString("N0", CultureInfo.InvariantCulture)} {(TempFilesCleaned == 1 ? "file" : "files")} cleaned");
            return parts.Count > 0 ? string.Join(" · ", parts) : $"{SuccessfulFixesCount} of {TotalFixesCount} succeeded";
        }
    }

    public string RunsHeadline => TotalRunsCount == 1
        ? Localization.CoreText.L("History.RunsHeadlineOne")
        : Localization.CoreText.L("History.RunsHeadlineMany", TotalRunsCount);
    public string RunsMeta
    {
        get
        {
            if (TotalRunsCount == 0) return Localization.CoreText.L("History.NoRunsRecorded");
            var other = TotalRunsCount - PassedRunsCount - WarningRunsCount - CriticalRunsCount;
            return other > 0
                ? Localization.CoreText.L("History.RunsBreakdownOther", PassedRunsCount, WarningRunsCount, CriticalRunsCount, other)
                : Localization.CoreText.L("History.RunsBreakdown", PassedRunsCount, WarningRunsCount, CriticalRunsCount);
        }
    }
}

/// <summary>
/// Builds the cumulative impact summary (disk space reclaimed, system memory saved, fixes applied, and test outcomes)
/// from persisted Event Log entries plus in-session remediation, memory suggestion, and service control records.
/// </summary>
public static class HistorySummary
{
    public const string RemediationModuleId = "Remediation";
    public const string ServiceFixModuleId = "ServiceAction";
    public const string MemoryFixModuleId = "MemoryOptimization";
    public const string UndoModuleId = "Undo";
    private const string DiskCleanupCategory = "Disk cleanup";
    private const string AppRemovalCategory = "App removal";
    private const string StorageCategory = "Storage optimization";
    private const string MemoryCategory = "Memory optimization";

    /// <summary>Removing apps frees disk space, not memory: listed and counted on its own.</summary>
    private static bool IsAppRemoval(MemoryActionType? action) =>
        action is MemoryActionType.RemoveApp or MemoryActionType.RemoveXboxApps or MemoryActionType.RemoveNarratorAddons;

    /// <summary>Shrinking the hibernation file frees disk space, not memory: a storage fix.</summary>
    private static bool IsStorageFix(MemoryActionType? action) => action is MemoryActionType.ReduceHibernateFile;

    /// <summary>The History category of a memory-suggestion action; the live record and its logged copy both go through here.</summary>
    private static string MemoryActionCategory(MemoryActionType? action) =>
        action is MemoryActionType.CleanStorage ? DiskCleanupCategory
        : IsAppRemoval(action) ? AppRemovalCategory
        : IsStorageFix(action) ? StorageCategory
        : MemoryCategory;

    public static bool IsFixEntry(HistoryEntry e) =>
        string.Equals(e.Module, RemediationModuleId, StringComparison.OrdinalIgnoreCase)
        || string.Equals(e.Module, ServiceFixModuleId, StringComparison.OrdinalIgnoreCase)
        || string.Equals(e.Module, MemoryFixModuleId, StringComparison.OrdinalIgnoreCase)
        || string.Equals(e.Module, UndoModuleId, StringComparison.OrdinalIgnoreCase);

    public static IReadOnlyList<FixDayGroup> GroupFixesByDay(IEnumerable<FixHistoryItem> fixes, DateTimeOffset localNow) =>
        fixes.GroupBy(f => DateOnly.FromDateTime(f.TimeUtc.ToLocalTime().Date))
            .OrderByDescending(g => g.Key)
            .Select(g =>
            {
                var list = g.ToList();
                var applied = list.Count(f => f.Success && !f.Undo);
                return new FixDayGroup(
                    g.Key,
                    HistoryQuery.DayLabel(list[0].TimeUtc.ToLocalTime(), localNow),
                    list,
                    applied,
                    list.Count(f => !f.Success && !f.Skipped));
            }).ToList();

    public static HistoryImpactSummary Build(
        IReadOnlyList<HistoryEntry> entries,
        RemediationService? remediation = null,
        MemorySuggestionService? memory = null,
        ServiceActionService? services = null,
        HistoryRange range = HistoryRange.All,
        DateTimeOffset? now = null)
    {
        var currentNow = now ?? DateTimeOffset.UtcNow;
        var span = HistoryQuery.RangeSpan(range);
        bool InRange(DateTimeOffset t) => span is null || t >= currentNow - span.Value;

        var filteredEntries = entries.Where(e => InRange(e.TimeUtc)).ToList();
        var diagnosticEntries = filteredEntries.Where(e => !IsFixEntry(e)).ToList();
        var persistedFixEntries = filteredEntries.Where(IsFixEntry).ToList();

        long diskBytes = 0;
        int tempFiles = 0;
        long memBytes = 0;
        int memFixes = 0;
        int totalFixes = 0;
        int okFixes = 0;
        int updatesInstalled = 0;
        int devicesReset = 0;
        int servicesAdjusted = 0;
        int appsRemoved = 0;
        int storageFixes = 0;

        var fixList = new List<FixHistoryItem>();
        // Fixes and undos of memory suggestions, logged or live, so an undo can take back what its fix had counted.
        var memActs = new List<(DateTimeOffset TimeUtc, string Suggestion, MemoryActionType? Action, bool Undone, bool DiskRestored, bool Ok, long DiskBytes, int FixIdx)>();
        var persistedUnmatched = new List<(DateTimeOffset TimeUtc, string Summary)>();

        static string NormalizeSummary(string? s) => (s ?? "").Replace("\r", " ").Replace("\n", " ").Trim();

        IReadOnlyList<(T Item, DateTimeOffset TimeUtc)> ExcludeAlreadyPersisted<T>(IEnumerable<T> items, Func<T, (DateTimeOffset TimeUtc, string Summary)> project)
        {
            var candidates = new List<(T Item, DateTimeOffset TimeUtc, string Summary)>();
            foreach (var item in items)
            {
                var (tUtc, summary) = project(item);
                if (InRange(tUtc)) candidates.Add((item, tUtc, NormalizeSummary(summary)));
            }
            if (candidates.Count == 0 || persistedUnmatched.Count == 0)
                return candidates.Select(c => (c.Item, c.TimeUtc)).ToList();

            var pairs = new List<(int PersistedIdx, int CandidateIdx, double DiffSeconds)>();
            for (var pIdx = 0; pIdx < persistedUnmatched.Count; pIdx++)
            {
                var (pTime, pSummary) = persistedUnmatched[pIdx];
                for (var cIdx = 0; cIdx < candidates.Count; cIdx++)
                {
                    if (!string.Equals(pSummary, candidates[cIdx].Summary, StringComparison.OrdinalIgnoreCase)) continue;
                    var diff = Math.Abs((pTime - candidates[cIdx].TimeUtc).TotalSeconds);
                    if (diff <= 60) pairs.Add((pIdx, cIdx, diff));
                }
            }
            pairs.Sort((a, b) => a.DiffSeconds.CompareTo(b.DiffSeconds));
            var usedPersisted = new HashSet<int>();
            var matchedCandidates = new HashSet<int>();
            foreach (var (pIdx, cIdx, _) in pairs)
            {
                if (usedPersisted.Contains(pIdx) || matchedCandidates.Contains(cIdx)) continue;
                usedPersisted.Add(pIdx);
                matchedCandidates.Add(cIdx);
            }
            foreach (var pIdx in usedPersisted.OrderByDescending(i => i))
                persistedUnmatched.RemoveAt(pIdx);

            var remaining = new List<(T Item, DateTimeOffset TimeUtc)>(candidates.Count - matchedCandidates.Count);
            for (var i = 0; i < candidates.Count; i++)
                if (!matchedCandidates.Contains(i)) remaining.Add((candidates[i].Item, candidates[i].TimeUtc));
            return remaining;
        }

        var memEntries = new List<(DateTimeOffset TimeUtc, string Summary, string? StoppedService)>();
        foreach (var e in persistedFixEntries)
        {
            if (string.Equals(e.Module, MemoryFixModuleId, StringComparison.OrdinalIgnoreCase))
                memEntries.Add((e.TimeUtc, NormalizeSummary(e.Summary),
                    e.Measurement("Kind") == nameof(MemoryActionType.StopService) && e.Measurement("Undone") != "1" ? e.Measurement("Target") : null));
        }
        if (memory is not null)
        {
            foreach (var m in memory.Recent)
            {
                var tUtc = new DateTimeOffset(m.When).ToUniversalTime();
                if (InRange(tUtc))
                    memEntries.Add((tUtc, NormalizeSummary(m.Message), m.Action == MemoryActionType.StopService && !m.Undone ? m.Target : null));
            }
        }

        // A service stopped by a memory suggestion is logged by both; matched by the service, since the messages are in the display language.
        bool IsDuplicateOfMemoryFix(DateTimeOffset svcTime, string svcSummary, string? action, string? service)
        {
            var s = NormalizeSummary(svcSummary);
            var stopped = action == nameof(ServiceAction.Stop) && !string.IsNullOrEmpty(service) ? service : null;
            foreach (var (memTime, memSummary, memStopped) in memEntries)
            {
                if (Math.Abs((memTime - svcTime).TotalSeconds) <= 30 &&
                    ((stopped is not null && string.Equals(memStopped, stopped, StringComparison.OrdinalIgnoreCase)) ||
                     (s.Length > 0 && string.Equals(memSummary, s, StringComparison.OrdinalIgnoreCase))))
                {
                    return true;
                }
            }
            return false;
        }

        // 1. Persisted fix entries from the Event Log
        foreach (var e in persistedFixEntries)
        {
            if (string.Equals(e.Module, ServiceFixModuleId, StringComparison.OrdinalIgnoreCase) &&
                IsDuplicateOfMemoryFix(e.TimeUtc, e.Summary, e.Measurement("Action"), e.Measurement("Service")))
            {
                continue;
            }

            var ok = string.Equals(e.Outcome, "OK", StringComparison.OrdinalIgnoreCase);
            var skipped = string.Equals(e.Outcome, "Skipped", StringComparison.OrdinalIgnoreCase);
            if (string.Equals(e.Module, UndoModuleId, StringComparison.OrdinalIgnoreCase))
            {
                fixList.Add(new(e.TimeUtc, "Undo", e.Measurement("Actor") ?? "Local user", ok, e.Summary, null)
                    { Undo = true, Skipped = skipped, Details = e.Details ?? [] });
                continue;
            }
            if (!skipped) totalFixes++;
            if (ok) okFixes++;

            var fb = LongMeas(e, "FreedDiskBytes");
            var rf = (int)LongMeas(e, "RemovedFiles");
            var mb = LongMeas(e, "FreedMemoryBytes");
            var up = (int)LongMeas(e, "UpdatesInstalled");
            var actor = e.Measurement("Actor") ?? "Local user";
            var kind = e.Measurement("Kind") ?? e.Module;
            var isMemoryModule = string.Equals(e.Module, MemoryFixModuleId, StringComparison.OrdinalIgnoreCase);
            MemoryActionType? action = isMemoryModule && Enum.TryParse<MemoryActionType>(kind, ignoreCase: true, out var parsed) ? parsed : null;
            var isStorageCleanup = action is MemoryActionType.CleanStorage;
            if (isStorageCleanup) mb = 0; // disk, not memory
            var isAppRemoval = IsAppRemoval(action);
            var isStorageFix = IsStorageFix(action);
            var undone = isMemoryModule && e.Measurement("Undone") == "1";
            var counts = ok && !undone; // an undo is listed, but it isn't a fix of its action's kind

            diskBytes += fb;
            tempFiles += rf;
            memBytes += mb;
            updatesInstalled += up;

            if (isAppRemoval && counts) appsRemoved++;
            if ((isStorageFix || isStorageCleanup || kind.Equals(nameof(RemediationKind.CleanTempFiles), StringComparison.OrdinalIgnoreCase)) && counts) storageFixes++;
            if (!isStorageCleanup && !isAppRemoval && !isStorageFix && (mb > 0 || isMemoryModule || kind.Equals(nameof(RemediationKind.EndProcessGroup), StringComparison.OrdinalIgnoreCase)))
                if (counts) memFixes++;
            if (kind is nameof(RemediationKind.RestartDevice) or nameof(RemediationKind.EnableDevice) && ok)
                devicesReset++;
            if (string.Equals(e.Module, ServiceFixModuleId, StringComparison.OrdinalIgnoreCase) && ok)
                servicesAdjusted++;

            var badge = FormatImpactBadge(fb, mb, up, rf);
            if (isMemoryModule) memActs.Add((e.TimeUtc, e.Measurement("Suggestion") ?? "", action, undone, e.Measurement("DiskRestored") == "1", ok, fb, fixList.Count));
            var category = action is not null
                ? MemoryActionCategory(action)
                : string.Equals(e.Module, RemediationModuleId, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(e.Test, "Automated fix", StringComparison.OrdinalIgnoreCase)
                    && Enum.TryParse<RemediationKind>(kind, ignoreCase: true, out var remKind)
                    ? FriendlyKind(remKind)
                    : e.Test;
            fixList.Add(new(e.TimeUtc, category, actor, ok, e.Summary, badge, undone ? null : e.Measurement("Kind"), e.Measurement("Target")) { Skipped = skipped, Undo = undone });
            persistedUnmatched.Add((e.TimeUtc, NormalizeSummary(e.Summary)));
        }

        // 2. Live in-session RemediationService records (if not already persisted in the Event Log list)
        if (remediation is not null)
        {
            foreach (var (r, tUtc) in ExcludeAlreadyPersisted(remediation.Recent, r => (new DateTimeOffset(r.When).ToUniversalTime(), r.Message)))
            {
                if (!r.Skipped) totalFixes++;
                var applied = r.Success && !r.Skipped;
                if (applied) okFixes++;
                diskBytes += r.FreedDiskBytes;
                tempFiles += r.RemovedFiles;
                memBytes += r.FreedMemoryBytes;
                updatesInstalled += r.UpdatesInstalled;

                if (r.Success && (r.FreedMemoryBytes > 0 || r.Kind == RemediationKind.EndProcessGroup))
                    memFixes++;
                if (r.Success && r.Kind is RemediationKind.RestartDevice or RemediationKind.EnableDevice)
                    devicesReset++;
                if (r.Success && r.Kind == RemediationKind.CleanTempFiles)
                    storageFixes++;

                var badge = FormatImpactBadge(r.FreedDiskBytes, r.FreedMemoryBytes, r.UpdatesInstalled, r.RemovedFiles);
                fixList.Add(new(tUtc, FriendlyKind(r.Kind), r.Actor, applied, r.Message, badge, r.Kind.ToString(), r.Target) { Skipped = r.Skipped });
            }
        }

        // 3. Live in-session MemorySuggestionService records
        if (memory is not null)
        {
            foreach (var (m, tUtc) in ExcludeAlreadyPersisted(memory.Recent, m => (new DateTimeOffset(m.When).ToUniversalTime(), m.Message)))
            {
                totalFixes++;
                if (m.Success) okFixes++;

                if (m.Action is MemoryActionType.CleanStorage)
                {
                    var bytes = m.FreedDiskBytes;
                    var files = (int)Math.Min(m.RemovedFiles, int.MaxValue);
                    diskBytes += bytes;
                    tempFiles += files;
                    if (m.Success) storageFixes++;
                    var diskBadge = FormatImpactBadge(bytes, 0, 0, files);
                    fixList.Add(new(tUtc, DiskCleanupCategory, memory.Actor, m.Success, m.Message, diskBadge, m.Undone ? null : m.Action?.ToString(), m.Target) { Undo = m.Undone });
                    continue;
                }

                // An undo is listed under its action's category, but it isn't a fix of that kind.
                if (m.Success && !m.Undone)
                {
                    if (IsAppRemoval(m.Action)) appsRemoved++;
                    else if (IsStorageFix(m.Action)) storageFixes++;
                    else memFixes++;
                }
                var freed = m.FreedMemoryBytes;
                memBytes += freed;
                diskBytes += m.FreedDiskBytes; // an app removal, or the hibernation file shrunk

                var badge = FormatImpactBadge(m.FreedDiskBytes, freed, 0, 0);
                memActs.Add((tUtc, m.SuggestionId, m.Action, m.Undone, m.DiskRestored, m.Success, m.FreedDiskBytes, fixList.Count));
                fixList.Add(new(tUtc, MemoryActionCategory(m.Action), memory.Actor, m.Success, m.Message, badge, m.Undone ? null : m.Action?.ToString(), m.Target) { Undo = m.Undone });
            }
            // Only amounts carried on a record are counted, the same as its logged copy: History never adds the session total,
            // whose gains under the measurable threshold the card reports as "No measurable change".
        }

        // An undo that put the files back (the app reinstalled, the hibernation file full size again) takes the fix's bytes and its
        // count out of the totals. An undo that only turned settings back on (the program stays uninstalled) changes nothing.
        // It pairs with the latest fix of the same suggestion before it; with none in range, nothing changes.
        var reversed = new HashSet<int>();
        foreach (var undo in memActs.Where(a => a.Undone && a.DiskRestored && a.Ok && a.Suggestion.Length > 0 && (IsAppRemoval(a.Action) || IsStorageFix(a.Action))).OrderBy(a => a.TimeUtc))
        {
            var fix = memActs.Where(a => !a.Undone && a.Ok && a.Action == undo.Action && a.TimeUtc <= undo.TimeUtc && !reversed.Contains(a.FixIdx) &&
                string.Equals(a.Suggestion, undo.Suggestion, StringComparison.OrdinalIgnoreCase)).OrderByDescending(a => a.TimeUtc).Cast<(DateTimeOffset TimeUtc, string Suggestion, MemoryActionType? Action, bool Undone, bool DiskRestored, bool Ok, long DiskBytes, int FixIdx)?>().FirstOrDefault();
            if (fix is not { } f) continue;
            reversed.Add(f.FixIdx);
            diskBytes -= f.DiskBytes;
            if (IsAppRemoval(f.Action)) appsRemoved--; else storageFixes--;
            if (f.DiskBytes > 0) fixList[undo.FixIdx] = fixList[undo.FixIdx] with { ImpactBadge = $"-{HardwareInventory.FormatBytes(f.DiskBytes)} disk" };
        }

        // 4. Live in-session ServiceActionService records
        if (services is not null)
        {
            var nonMemServices = services.Recent.Where(s => !IsDuplicateOfMemoryFix(new DateTimeOffset(s.When).ToUniversalTime(), s.Message, s.Action.ToString(), s.ServiceName));
            foreach (var (s, tUtc) in ExcludeAlreadyPersisted(nonMemServices, s => (new DateTimeOffset(s.When).ToUniversalTime(), s.Message)))
            {
                totalFixes++;
                if (s.Success)
                {
                    okFixes++;
                    servicesAdjusted++;
                }
                fixList.Add(new(tUtc, $"Service ({s.Action})", s.Actor, s.Success, s.Message, null));
            }
        }

        var passed = diagnosticEntries.Count(e => string.Equals(e.Outcome, "OK", StringComparison.OrdinalIgnoreCase));
        var warn = diagnosticEntries.Count(e => string.Equals(e.Outcome, "Warning", StringComparison.OrdinalIgnoreCase));
        var crit = diagnosticEntries.Count(e => string.Equals(e.Outcome, "Critical", StringComparison.OrdinalIgnoreCase));

        return new(
            diskBytes,
            tempFiles,
            memBytes,
            memFixes,
            totalFixes,
            okFixes,
            updatesInstalled,
            devicesReset,
            servicesAdjusted,
            appsRemoved,
            storageFixes,
            diagnosticEntries.Count,
            passed,
            warn,
            crit,
            fixList.OrderByDescending(f => f.TimeUtc).ToList());
    }

    public static string FriendlyKind(RemediationKind kind) => kind switch
    {
        RemediationKind.CheckAndInstallDriverUpdates => "Driver updates",
        RemediationKind.ReinstallVendorDriver or RemediationKind.InstallAllVendorDrivers => "Vendor driver install",
        RemediationKind.CheckAndInstallWindowsUpdates or RemediationKind.InstallUpdate => "Windows updates",
        RemediationKind.AnalyzeComponentStore or RemediationKind.CleanUpComponentStore or RemediationKind.RepairComponentStore
            or RemediationKind.RepairComponentStoreFromImage or RemediationKind.RepairSystemFiles or RemediationKind.RepairWindowsSystemFiles => "Windows repair",
        RemediationKind.RestartDevice => "Device reset",
        RemediationKind.EnableDevice => "Device enabled",
        RemediationKind.ScanHardwareChanges => "Hardware scan",
        RemediationKind.SetBalancedPowerPlan => "Power plan",
        RemediationKind.DisableFastStartup => "Fast Startup",
        RemediationKind.ScheduleCleanRestart or RemediationKind.CancelScheduledRestart => "System restart",
        RemediationKind.EndProcessGroup => "Memory / process",
        RemediationKind.DisableSystemProxy => "System proxy",
        RemediationKind.FlushDnsAndRenewIp or RemediationKind.SetPublicDns or RemediationKind.ResetDhcpDns => "DNS & network",
        RemediationKind.CleanTempFiles or RemediationKind.DeleteDuplicateFiles or RemediationKind.DeleteLargeFile => DiskCleanupCategory,
        RemediationKind.OptimizeSsd => "SSD optimization",
        RemediationKind.DisableDeviceWake => "Device wake",
        RemediationKind.DisableWakeTimer => "Wake timer",
        RemediationKind.InstallBiosUpdate => "BIOS update",
        RemediationKind.OpenSettings => "Windows Settings",
        RemediationKind.EnableStorageSense => "Storage Sense",
        RemediationKind.ResetMaxProcessorState => "Maximum processor state",
        RemediationKind.MovePackageCacheToDevDrive => "Dev Drive package cache",
        RemediationKind.CreatePersistentDevDrive => "Persistent Dev Drive",
        RemediationKind.InstallDotNetSdk => ".NET SDK",
        RemediationKind.UnmuteAudioEndpoint or RemediationKind.RaiseAudioVolume or RemediationKind.SetDefaultAudioEndpoint or RemediationKind.EnableAudioEndpoint
            or RemediationKind.ResetAudioFormat or RemediationKind.ToggleAudioEnhancements or RemediationKind.UnmuteAudioSession
            or RemediationKind.EvenAudioBalance => "Sound",
        RemediationKind.AllowCapturePrivacy => "Privacy",
        RemediationKind.SetHpBatteryChargeLimit => "Battery charge limit",
        RemediationKind.CloseAudioHolder => "Sound / app closed",
        RemediationKind.StartAudioServices or RemediationKind.RestartAudioServices or RemediationKind.SetAudioServicesAutomatic => "Sound / Windows Audio",
        RemediationKind.EnableSystemProtection => "System Protection",
        RemediationKind.CreateRestorePoint => "System Restore point",
        RemediationKind.EnlargeRestorePointStorage => "Restore point storage",
        RemediationKind.DisableStartupItem => "Startup app",
        RemediationKind.UninstallProgram => "Program uninstalled",
        RemediationKind.DisableOfficeAddin => "Office add-in",
        RemediationKind.ApplySecuritySetting or RemediationKind.ApplyLinuxSysctl or RemediationKind.ApplyLinuxSshSetting => "Security setting",
        RemediationKind.EnableLinuxFirewall => "Firewall",
        RemediationKind.EnableLinuxAutoUpdates => "Automatic updates",
        RemediationKind.RebootToUefiSetup => "UEFI setup reboot",
        RemediationKind.RestartLinuxService => "Service restart",
        RemediationKind.ResetFailedLinuxService => "Service failed state cleared",
        RemediationKind.InstallLinuxDrivers => "Driver updates",
        RemediationKind.InstallLinuxTool => "Diagnostic tool install",
        RemediationKind.InstallLinuxFirmware => "Firmware update",
        RemediationKind.InstallLinuxUpdates => "System updates",
        RemediationKind.SyncSystemClock => "PC clock",
        _ => "Automated fix",
    };

    /// <summary>Formats a <see cref="RemediationRecord"/> as an Event 1100 payload (current format) so it persists in Event Log history.</summary>
    public static string FormatRemediationEvent(RemediationRecord rec, string? machine, string? appVersion)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Test result: {RemediationModuleId}");
        sb.AppendLine($"Module id: {HistoryIds.Remediation:D}");
        sb.AppendLine($"Test: {FriendlyKind(rec.Kind)}");
        sb.AppendLine($"Outcome: {(!rec.Success ? "Warning" : rec.Skipped ? "Skipped" : "OK")}");
        sb.AppendLine($"Summary: {rec.Message.Replace("\r", " ").Replace("\n", " ").Trim()}");
        sb.AppendLine($"Finished: {new DateTimeOffset(rec.When).ToString("O", CultureInfo.InvariantCulture)}");
        if (!string.IsNullOrWhiteSpace(machine)) sb.AppendLine($"Machine: {machine}");
        if (!string.IsNullOrWhiteSpace(appVersion)) sb.AppendLine($"App version: {appVersion}");
        sb.AppendLine($"Format: {ResultEventLogger.FormatVersion}");
        sb.AppendLine("Measurements:");
        sb.AppendLine($"  Kind={rec.Kind}");
        sb.AppendLine($"  Actor={rec.Actor}");
        if (rec.FreedDiskBytes > 0) sb.AppendLine($"  FreedDiskBytes={rec.FreedDiskBytes.ToString(CultureInfo.InvariantCulture)}");
        if (rec.RemovedFiles > 0) sb.AppendLine($"  RemovedFiles={rec.RemovedFiles.ToString(CultureInfo.InvariantCulture)}");
        if (rec.FreedMemoryBytes > 0) sb.AppendLine($"  FreedMemoryBytes={rec.FreedMemoryBytes.ToString(CultureInfo.InvariantCulture)}");
        if (rec.UpdatesInstalled > 0) sb.AppendLine($"  UpdatesInstalled={rec.UpdatesInstalled.ToString(CultureInfo.InvariantCulture)}");
        return sb.ToString().TrimEnd();
    }

    /// <summary>Formats a <see cref="ServiceActionRecord"/> as an Event 1100 payload (current format) so it persists in Event Log history.</summary>
    public static string FormatServiceEvent(ServiceActionRecord rec, string? machine, string? appVersion)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Test result: {ServiceFixModuleId}");
        sb.AppendLine($"Module id: {HistoryIds.ServiceAction:D}");
        sb.AppendLine($"Test: Service ({rec.Action})");
        sb.AppendLine($"Outcome: {(rec.Success ? "OK" : "Warning")}");
        sb.AppendLine($"Summary: {rec.Message.Replace("\r", " ").Replace("\n", " ").Trim()}");
        sb.AppendLine($"Finished: {new DateTimeOffset(rec.When).ToString("O", CultureInfo.InvariantCulture)}");
        if (!string.IsNullOrWhiteSpace(machine)) sb.AppendLine($"Machine: {machine}");
        if (!string.IsNullOrWhiteSpace(appVersion)) sb.AppendLine($"App version: {appVersion}");
        sb.AppendLine($"Format: {ResultEventLogger.FormatVersion}");
        sb.AppendLine("Measurements:");
        sb.AppendLine($"  Action={rec.Action}");
        sb.AppendLine($"  Actor={rec.Actor}");
        sb.AppendLine($"  Service={rec.ServiceName}");
        return sb.ToString().TrimEnd();
    }

    private static long LongMeas(HistoryEntry e, string name) =>
        long.TryParse(e.Measurement(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? Math.Max(0, v) : 0;

    private static string? FormatImpactBadge(long diskBytes, long memBytes, int updates, int files)
    {
        if (diskBytes > 0) return $"+{HardwareInventory.FormatBytes(diskBytes)} disk";
        if (memBytes > 0) return $"+{HardwareInventory.FormatBytes(memBytes)} RAM";
        if (updates > 0) return $"{AreaModuleBase.Plural(updates, "update")}";
        if (files > 0) return $"{AreaModuleBase.Plural(files, "file")} cleaned";
        return null;
    }

    private static readonly HashSet<string> MatchStopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "the", "for", "and", "from", "with", "this", "that", "will", "into", "back", "was", "are", "not", "all", "can", "off", "out",
    };

    /// <summary>
    /// Pairs each reversible <see cref="Changes.ChangeRecord"/> in <paramref name="journal"/> with at most one successful
    /// <see cref="FixHistoryItem"/> in <paramref name="fixes"/> (matched by timestamp proximity, the kind of change its action makes, and label/target/summary affinity).
    /// </summary>
    public static Dictionary<FixHistoryItem, Changes.ChangeRecord> MatchUndoableChanges(
        IReadOnlyList<FixHistoryItem> fixes,
        IReadOnlyList<Changes.ChangeRecord> journal)
    {
        var result = new Dictionary<FixHistoryItem, Changes.ChangeRecord>(ReferenceEqualityComparer.Instance);
        if (fixes.Count == 0 || journal.Count == 0) return result;

        var reversible = journal.Where(c => Changes.Undoability.Of(c) != Changes.UndoSupport.None).ToList();
        if (reversible.Count == 0) return result;

        var candidates = new List<(int FixIdx, int ChangeIdx, int Score, double DiffSeconds)>();
        for (var fIdx = 0; fIdx < fixes.Count; fIdx++)
        {
            var fix = fixes[fIdx];
            if (!fix.Success || fix.Undo) continue;
            var fixNorm = NormalizeForMatch(fix.Summary);
            var fixText = $"{fixNorm} {fix.Category}";
            var fixWords = SignificantWords(fixText);

            for (var cIdx = 0; cIdx < reversible.Count; cIdx++)
            {
                var change = reversible[cIdx];
                var diff = Math.Abs((fix.TimeUtc - change.TimeUtc).TotalSeconds);
                if (diff > 120) continue;

                var score = ScoreUndoMatch(change, fix, fixNorm, fixText, fixWords);
                if (score <= 0) continue;
                candidates.Add((fIdx, cIdx, score, diff));
            }
        }

        candidates.Sort((a, b) =>
        {
            var byScore = b.Score.CompareTo(a.Score);
            return byScore != 0 ? byScore : a.DiffSeconds.CompareTo(b.DiffSeconds);
        });

        var usedFixes = new HashSet<int>();
        var usedChanges = new HashSet<int>();
        foreach (var (fIdx, cIdx, _, _) in candidates)
        {
            if (!usedFixes.Add(fIdx) || !usedChanges.Add(cIdx)) continue;
            result[fixes[fIdx]] = reversible[cIdx];
        }
        return result;
    }

    private static int ScoreUndoMatch(Changes.ChangeRecord change, FixHistoryItem fix, string fixNorm, string fixText, HashSet<string> fixWords)
    {
        var score = 0;
        // Independent of the display language: words alone don't pair Japanese or Chinese texts, which have no spaces between them.
        if (MakesChange(fix.Action, change))
        {
            score += 60;
            if (!string.IsNullOrEmpty(change.Target) && string.Equals(fix.Target, change.Target, StringComparison.OrdinalIgnoreCase)) score += 60;
        }
        var labelNorm = NormalizeForMatch(change.Label);
        if (labelNorm.Length > 0 && fixNorm.Length > 0)
        {
            if (string.Equals(labelNorm, fixNorm, StringComparison.OrdinalIgnoreCase))
                score += 120;
            else if (fixNorm.Contains(labelNorm, StringComparison.OrdinalIgnoreCase) || labelNorm.Contains(fixNorm, StringComparison.OrdinalIgnoreCase))
                score += 90;
        }

        if (!string.IsNullOrWhiteSpace(change.Target) && !Guid.TryParse(change.Target, out _))
        {
            var target = change.Target.Trim();
            var pipe = target.IndexOf('|');
            if (pipe >= 0 && pipe + 1 < target.Length) target = target[(pipe + 1)..];
            if (target.Length >= 3 && fixText.Contains(target, StringComparison.OrdinalIgnoreCase))
                score += 40;
        }

        if (labelNorm.Length > 0)
        {
            foreach (var w in SignificantWords(labelNorm))
            {
                if (fixWords.Contains(w)) score += 15;
            }
        }

        return score;
    }

    /// <summary>Whether this action (a <see cref="MemoryActionType"/> or <see cref="RemediationKind"/> name) journals this kind of change.</summary>
    private static bool MakesChange(string? action, Changes.ChangeRecord c)
    {
        bool Sets(params Changes.RegistrySetting[] settings) => c.Kind == Changes.ChangeKind.RegistryValue
            && settings.Any(s => string.Equals(s.Target, c.Target, StringComparison.OrdinalIgnoreCase));

        if (Enum.TryParse<MemoryActionType>(action, out var memory))
            return memory switch
            {
                MemoryActionType.DisableStartup => c.Kind == Changes.ChangeKind.StartupApp,
                MemoryActionType.StopService => c.Kind == Changes.ChangeKind.ServiceRunning,
                MemoryActionType.SetServiceManual or MemoryActionType.SetServiceDisabled => c.Kind == Changes.ChangeKind.ServiceStartType,
                MemoryActionType.EnableBrowserMemorySaver => c.Kind == Changes.ChangeKind.BrowserSettings,
                MemoryActionType.BlockBrowserExtension => c.Kind == Changes.ChangeKind.ExtensionBlock,
                MemoryActionType.StopBrowserBackground => c.Kind == Changes.ChangeKind.BrowserLocalStateValue || Sets(Changes.RegistryAllowlist.EdgeStartupBoostPolicy),
                MemoryActionType.DisableTransparency => c.Kind == Changes.ChangeKind.Transparency,
                MemoryActionType.DisableFastStartup => c.Kind == Changes.ChangeKind.FastStartup,
                MemoryActionType.AutoManagePageFile or MemoryActionType.IncreasePageFile => c.Kind == Changes.ChangeKind.PageFile,
                MemoryActionType.ReduceHibernateFile => c.Kind == Changes.ChangeKind.HiberFileType,
                MemoryActionType.SetPdfDefaultPrinter => c.Kind == Changes.ChangeKind.DefaultPrinter,
                MemoryActionType.DisableWidgets => Sets(Changes.RegistryAllowlist.WidgetsPolicy),
                MemoryActionType.DisableSearchHighlights => Sets(Changes.RegistryAllowlist.SearchHighlightsPolicy, Changes.RegistryAllowlist.SearchHighlightsToggle),
                MemoryActionType.DisableOfficeOptionalExperiences => Sets(Changes.RegistryAllowlist.OfficeOptionalConnectedExperiences),
                MemoryActionType.SkipOfficeStartScreen => Sets(Changes.RegistryAllowlist.WordStartScreen, Changes.RegistryAllowlist.ExcelStartScreen, Changes.RegistryAllowlist.PowerPointStartScreen),
                MemoryActionType.StopSilentAppInstalls => Sets([.. AppRemoval.ContentDeliverySettings]),
                _ => false,
            };

        return Enum.TryParse<RemediationKind>(action, out var fix) && fix switch
        {
            RemediationKind.SetBalancedPowerPlan => c.Kind == Changes.ChangeKind.PowerPlan,
            RemediationKind.ResetMaxProcessorState => c.Kind == Changes.ChangeKind.PowerSetting,
            RemediationKind.DisableFastStartup => c.Kind == Changes.ChangeKind.FastStartup,
            RemediationKind.DisableSystemProxy => c.Kind == Changes.ChangeKind.SystemProxy,
            RemediationKind.SetPublicDns or RemediationKind.ResetDhcpDns => c.Kind == Changes.ChangeKind.AdapterDns,
            RemediationKind.ApplySecuritySetting => c.Kind == Changes.ChangeKind.SecuritySetting,
            RemediationKind.DisableDeviceWake => c.Kind == Changes.ChangeKind.DeviceWake,
            RemediationKind.DisableWakeTimer => c.Kind == Changes.ChangeKind.WakeTimer,
            RemediationKind.SetHpBatteryChargeLimit => c.Kind == Changes.ChangeKind.HpBiosSetting,
            RemediationKind.EnableSystemProtection => c.Kind == Changes.ChangeKind.SystemProtection,
            RemediationKind.EnlargeRestorePointStorage => c.Kind == Changes.ChangeKind.ShadowStorage,
            RemediationKind.DisableStartupItem => c.Kind is Changes.ChangeKind.StartupApp or Changes.ChangeKind.ServiceStartType or Changes.ChangeKind.ScheduledTask,
            RemediationKind.EnableStorageSense => Sets(Changes.RegistryAllowlist.StorageSenseEnabled),
            _ => false,
        };
    }

    private static string NormalizeForMatch(string? s)
    {
        var t = (s ?? "").Replace("\r", " ").Replace("\n", " ").Trim();
        if (t.StartsWith("Done:", StringComparison.OrdinalIgnoreCase))
            t = t[5..].TrimStart();
        return t.TrimEnd('.');
    }

    private static HashSet<string> SignificantWords(string text)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var start = -1;
        for (var i = 0; i <= text.Length; i++)
        {
            var isWord = i < text.Length && (char.IsLetterOrDigit(text[i]) || text[i] == '-');
            if (isWord && start < 0) start = i;
            else if (!isWord && start >= 0)
            {
                var len = i - start;
                if (len >= 3)
                {
                    var w = text[start..i];
                    if (!MatchStopWords.Contains(w)) set.Add(w);
                }
                start = -1;
            }
        }
        return set;
    }
}
