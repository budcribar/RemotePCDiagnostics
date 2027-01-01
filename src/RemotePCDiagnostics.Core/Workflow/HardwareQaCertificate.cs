using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Core.Workflow;

public enum HardwareQaVerdict
{
    CertifiedPass,
    PassedWithNotes,
    AttentionRequired,
    IntakeSnapshot,
}

public enum HardwareQaStage
{
    Final,
    Intake,
}

public sealed record HardwareQaCatalogItem(string Id, string Label, bool DefaultSelected);

public sealed record HardwareQaGroup(string Id, string Label, IReadOnlyList<HardwareQaCatalogItem> Items);

public sealed record QaBenchmarkMetric(
    string Kind,
    string Label,
    string? Before,
    string? After = null,
    string? Change = null,
    string? Verdict = null,
    /// <summary>What the number means, in plain words, for the certificate's speed page.</summary>
    string? Meaning = null);

public sealed record QaBenchmarkSummary(
    string Mode,
    string? Headline,
    double? OverallPercent,
    bool CleanBoot,
    IReadOnlyList<QaBenchmarkMetric> Metrics)
{
    public static QaBenchmarkSummary? FromRuns(
        HardwareQaStage stage,
        BenchmarkRun? before,
        BenchmarkRun? after,
        bool intakeBaselineRecorded = false,
        bool? cleanBoot = null)
    {
        static bool HasMeasured(BenchmarkRun? r) => r is not null && r.Measurements.Any(m => m.Median is not null);
        var hasBefore = HasMeasured(before);
        var hasAfter = HasMeasured(after);
        if (!hasBefore && !hasAfter)
            return null;

        if (stage == HardwareQaStage.Intake)
        {
            if (!hasBefore) return null;
            var metrics = PickSingleRunMetrics(before!, asBefore: true);
            if (metrics.Count == 0) return null;
            var isClean = cleanBoot ?? (before!.Get(BenchmarkKind.BootTime)?.Median is not null);
            return new QaBenchmarkSummary(
                Mode: "baseline",
                Headline: isClean ? "Clean-boot intake baseline" : "Intake baseline",
                OverallPercent: null,
                CleanBoot: isClean,
                Metrics: metrics);
        }

        // Final stage:
        if (hasBefore && hasAfter)
        {
            var cmp = BenchmarkComparison.Build(before, after);
            var metrics = PickComparisonMetrics(cmp);
            if (metrics.Count > 0)
            {
                var isClean = cleanBoot ?? (before!.Get(BenchmarkKind.BootTime)?.Median is not null && after!.Get(BenchmarkKind.BootTime)?.Median is not null);
                var betterCount = cmp.Deltas.Count(d => d.Verdict == BenchmarkVerdict.Better);
                var comparedCount = cmp.Deltas.Count(d => d.Verdict != BenchmarkVerdict.NotMeasured);
                var headline = betterCount > 0
                    ? $"{betterCount} of {comparedCount} metrics improved{(isClean ? " · clean boot" : "")}"
                    : $"{cmp.OverallText}{(isClean ? " · clean boot" : "")}";
                return new QaBenchmarkSummary(
                    Mode: "comparison",
                    Headline: headline,
                    OverallPercent: cmp.OverallPercent,
                    CleanBoot: isClean,
                    Metrics: metrics);
            }
        }

        // If Intake recorded Before and Final hasn't run After yet, return null so Final keeps "benchmark" ticked for the After pass.
        if (!hasAfter && hasBefore && intakeBaselineRecorded)
            return null;

        var single = hasAfter ? after! : before!;
        var singleMetrics = PickSingleRunMetrics(single, asBefore: false);
        if (singleMetrics.Count == 0) return null;
        var singleClean = cleanBoot ?? (single.Get(BenchmarkKind.BootTime)?.Median is not null);
        return new QaBenchmarkSummary(
            Mode: "final_only",
            Headline: singleClean ? Localization.CoreText.L("Core.Workflow.CertPostServiceCleanBoot") : "Verified post-service performance",
            OverallPercent: null,
            CleanBoot: singleClean,
            Metrics: singleMetrics);
    }

    /// <summary>Every measurement of one run, in the benchmark's own order.</summary>
    private static List<QaBenchmarkMetric> PickSingleRunMetrics(BenchmarkRun run, bool asBefore) =>
        Benchmarks.Benchmarks.All
            .Where(i => !Benchmarks.Benchmarks.IsDeveloperKind(i.Kind) && run.Get(i.Kind)?.Median is not null)
            .Select(i =>
            {
                var text = i.Show(run.Get(i.Kind)!.Median!.Value);
                return new QaBenchmarkMetric(i.Kind.ToString(), i.Title, asBefore ? text : null, asBefore ? null : text, Meaning: i.ClientMeaning);
            })
            .ToList();

    /// <summary>Every measurement taken both times: what changed first, then what stayed the same.</summary>
    private static List<QaBenchmarkMetric> PickComparisonMetrics(BenchmarkComparison cmp) =>
        cmp.Deltas
            .Where(d => d.Verdict != BenchmarkVerdict.NotMeasured && d.Before is not null && d.After is not null && !Benchmarks.Benchmarks.IsDeveloperKind(d.Info.Kind))
            .OrderBy(d => d.Verdict switch { BenchmarkVerdict.Better => 0, BenchmarkVerdict.Worse => 1, _ => 2 })
            .Select(d => new QaBenchmarkMetric(
                Kind: d.Info.Kind.ToString(),
                Label: d.Info.Title,
                Before: d.Info.Show(d.Before!.Value),
                After: d.Info.Show(d.After!.Value),
                Change: d.Verdict is BenchmarkVerdict.Better or BenchmarkVerdict.Worse ? d.ChangeSummary : Localization.CoreText.L("Bench.DeltaNoRealChange"),
                Verdict: d.Verdict switch { BenchmarkVerdict.Better => "better", BenchmarkVerdict.Worse => "worse", _ => "same" },
                Meaning: d.Info.ClientMeaning))
            .ToList();
}

public sealed record HardwareQaItem(
    string Id,
    string Label,
    DiagnosticStatus Status,
    string Summary,
    bool Cancelled = false,
    string Group = "",
    /// <summary>The check ran but reached no verdict on this PC (Couldn't run, Not applicable): shown with its reason, not left out.</summary>
    bool Ran = false);

public sealed record QaStressChart(
    string Id,
    string ItemId,
    string Title,
    DiagnosticStatus Status,
    string Summary,
    StressThermalSeries Series,
    string? SecondaryUnit = null,
    double? LoadStartSeconds = null,
    double? LoadEndSeconds = null);

public sealed record HardwareQaSnapshot(
    string CertificateId,
    string VerificationHash,
    string QrPayload,
    DateTimeOffset Generated,
    string MachineName,
    string ManufacturerModel,
    string SerialNumber,
    string Processor,
    string Memory,
    string Storage,
    string OperatingSystem,
    HardwareQaVerdict Verdict,
    IReadOnlyList<HardwareQaItem> Items,
    ShopBranding? Branding = null,
    bool Simulated = false,
    HardwareQaStage Stage = HardwareQaStage.Final,
    QaBenchmarkSummary? Benchmark = null,
    IReadOnlyList<QaStressChart>? StressCharts = null,
    /// <summary>What the service changed on the PC, listed under the speed before and after.</summary>
    IReadOnlyList<string>? Changes = null)
{
    public int TestedCount => Items.Count(i => IsTested(i));
    public int PassedCount => Items.Count(i => i.Status == DiagnosticStatus.Ok && !i.Cancelled);
    public int WarningCount => Items.Count(i => i.Status == DiagnosticStatus.Warning && !i.Cancelled);
    public int ErrorCount => Items.Count(i => i.Status == DiagnosticStatus.Error && !i.Cancelled);

    public static bool IsTested(HardwareQaItem i) =>
        i.Status is DiagnosticStatus.Ok or DiagnosticStatus.Warning or DiagnosticStatus.Error && !i.Cancelled;

    /// <summary>Only tests that actually ran (not unselected or skipped for missing hardware) appear on the customer QA report.</summary>
    public static bool ShouldShowOnReport(HardwareQaItem i) => i.Status != DiagnosticStatus.NotRun;
}

/// <summary>A certificate or intake report read back from the file it was saved to (<see cref="HardwareQaCertificate.ReadSaved"/>).</summary>
/// <param name="SnapshotJson">The snapshot embedded in the file, as <see cref="HardwareQaCertificate.ToSnapshotJson"/> wrote it.</param>
public sealed record SavedQaCertificate(
    string Html,
    string SnapshotJson,
    string CertificateId,
    string VerificationHash,
    string MachineName,
    string ManufacturerModel,
    string SerialNumber,
    HardwareQaVerdict Verdict);

/// <summary>
/// Builds a self-contained, printable Buyer Hardware QA Certificate (page 1, then the speed measurements and the stress charts when there are any) with an inline ISO/IEC 18004 vector QR badge and tamper-evident
/// SHA-256 digest for laptop refurbishers (eBay, Swappa, BackMarket) and repair shop bench QA — with zero hardware audio/USB dongles.
/// </summary>
public static class HardwareQaCertificate
{
    /// <summary>Canonical QA subsystem tree shared by the QA selection UI, runner, and grouped certificate report.</summary>
    public static IReadOnlyList<HardwareQaGroup> Groups =>
    [
        new("hardware-health", Localization.CoreText.L("Cert.GroupHardwareHealth"),
        [
            new("hardware", TestNames.ForCertItem("hardware"), DefaultSelected: true),
            new("battery", TestNames.ForCertItem("battery"), DefaultSelected: true),
            new("smart", TestNames.ForCertItem("smart"), DefaultSelected: true),
            new("sensors", TestNames.ForCertItem("sensors"), DefaultSelected: true),
            new("stability", TestNames.ForCertItem("stability"), DefaultSelected: true),
            new("usb", TestNames.ForCertItem("usb"), DefaultSelected: true),
            new("displays", TestNames.ForCertItem("displays"), DefaultSelected: true),
            new("device-sensors", TestNames.ForCertItem("device-sensors"), DefaultSelected: true),
            new("drive-self-test", TestNames.ForCertItem("drive-self-test"), DefaultSelected: true),
            new("cooling", TestNames.ForCertItem("cooling"), DefaultSelected: false),
        ]),
        new("performance", "Performance",
        [
            new("benchmark", TestNames.ForCertItem("benchmark"), DefaultSelected: false),
        ]),
        new("stress", Localization.CoreText.L("Cert.GroupStress"),
        [
            new("cpu-stress", TestNames.ForCertItem("cpu-stress"), DefaultSelected: true),
            new("ram-test", TestNames.ForCertItem("ram-test"), DefaultSelected: true),
            new("disk-speed", TestNames.ForCertItem("disk-speed"), DefaultSelected: true),
            new("gpu-stress", TestNames.ForCertItem("gpu-stress"), DefaultSelected: true),
            new("gpu-memory", TestNames.ForCertItem("gpu-memory"), DefaultSelected: true),
            new("npu", TestNames.ForCertItem("npu"), DefaultSelected: false),
        ]),
        new("peripherals", Localization.CoreText.L("Cert.GroupPeripherals"),
        [
            new("audio", TestNames.ForCertItem("audio"), DefaultSelected: true),
            new("webcam", TestNames.ForCertItem("webcam"), DefaultSelected: true),
        ]),
        // Someone at the bench does each of these by hand, so they get their own group on the QA page and the certificate.
        new("interactive", Localization.CoreText.L("Cert.GroupInteractive"),
        [
            new("keyboard", TestNames.ForCertItem("keyboard"), DefaultSelected: false),
            new("display", TestNames.ForCertItem("display"), DefaultSelected: false),
            // The QA page turns the pointer test on by default on PCs with a battery.
            new("pointer", TestNames.ForCertItem("pointer"), DefaultSelected: false),
            new("charger", TestNames.ForCertItem("charger"), DefaultSelected: false),
            new("usb-port", TestNames.ForCertItem("usb-port"), DefaultSelected: false),
            new("video-output", TestNames.ForCertItem("video-output"), DefaultSelected: false),
            new("ethernet", TestNames.ForCertItem("ethernet"), DefaultSelected: false),
            new("fingerprint", TestNames.ForCertItem("fingerprint"), DefaultSelected: false),
            new("mic-to-speaker", TestNames.ForCertItem("mic-to-speaker"), DefaultSelected: false),
            new("sound-check", TestNames.ForCertItem("sound-check"), DefaultSelected: false),
            new("audio-devices", TestNames.ForCertItem("audio-devices"), DefaultSelected: false),
        ]),
        new("windows-security", Localization.CoreText.L("Cert.GroupWindowsSecurity"),
        [
            new("drivers", TestNames.ForCertItem("drivers"), DefaultSelected: true),
            new("integrity", TestNames.ForCertItem("integrity"), DefaultSelected: true),
            new("security", TestNames.ForCertItem("security"), DefaultSelected: false),
        ]),
    ];

    /// <summary>
    /// Returns <see cref="Groups"/> plus any custom non-curated <see cref="TestPlan.TestCatalog"/> items in
    /// <paramref name="includeExtraItemIds"/> (tests toggled "On certificate" in Test defaults) placed in their matching group.
    /// </summary>
    public static IReadOnlyList<HardwareQaGroup> SelectableGroups(IReadOnlyCollection<string>? includeExtraItemIds = null)
    {
        if (includeExtraItemIds is not { Count: > 0 })
            return Groups;

        var known = new HashSet<string>(AllSelectableItemIds, StringComparer.OrdinalIgnoreCase);
        var extrasByGroup = new Dictionary<string, List<HardwareQaCatalogItem>>(StringComparer.OrdinalIgnoreCase);
        foreach (var test in TestPlan.TestCatalog.All)
        {
            if (test.CertItem is not null) continue;
            var id = TestPlan.TestCatalog.EffectiveCertItemId(test);
            if (known.Contains(id) || !includeExtraItemIds.Contains(id, StringComparer.OrdinalIgnoreCase)) continue;
            var groupId = GroupIdForGenericTest(test);
            if (!extrasByGroup.TryGetValue(groupId, out var list))
                extrasByGroup[groupId] = list = [];
            list.Add(new HardwareQaCatalogItem(id, TestNames.ForTest(test), DefaultSelected: false));
        }

        if (extrasByGroup.Count == 0)
            return Groups;

        return Groups.Select(g => extrasByGroup.TryGetValue(g.Id, out var extra)
            ? g with { Items = [.. g.Items, .. extra] }
            : g).ToList();
    }

    private static string GroupIdForGenericTest(TestPlan.TestInfo test)
    {
        if (test.Id is "Services" or "EventLog" or "WindowsMaintenance" or "Programs" or "OfficeAddins" or "MemoryScan" or "StorageScan" or "DeveloperSetup" or "SecurityEssentials")
            return "windows-security";
        return test.Place switch
        {
            TestPlan.TestPlace.Stress => "stress",
            TestPlan.TestPlace.HandsOn => "interactive",
            _ => "hardware-health",
        };
    }

    public static IReadOnlyList<string> AllSelectableItemIds { get; } =
        Groups.SelectMany(g => g.Items).Select(i => i.Id).ToList();

    public static IReadOnlyList<string> DefaultSelectedItemIds { get; } =
        Groups.SelectMany(g => g.Items).Where(i => i.DefaultSelected).Select(i => i.Id).ToList();

    public static string GroupLabelFor(string itemId) => itemId switch
    {
        "hardware" or "battery" or "smart" or "sensors" or "stability" or "usb" or "displays" or "device-sensors" or "drive-self-test" or "cooling" => Localization.CoreText.L("Cert.GroupHardwareHealth"),
        "benchmark" => "Performance",
        "cpu-stress" or "ram-test" or "disk-speed" or "gpu-stress" or "gpu-memory" or "npu" => Localization.CoreText.L("Cert.GroupStress"),
        "audio" or "webcam" => Localization.CoreText.L("Cert.GroupPeripherals"),
        "keyboard" or "display" or "pointer" or "charger" or "usb-port" or "video-output" or "ethernet" or "fingerprint"
            or "mic-to-speaker" or "sound-check" or "audio-devices" => Localization.CoreText.L("Cert.GroupInteractive"),
        "drivers" or "integrity" or "security" => Localization.CoreText.L("Cert.GroupWindowsSecurity"),
        _ => GenericGroupLabelFor(itemId),
    };

    private static string GenericGroupLabelFor(string itemId)
    {
        if (TestPlan.TestCatalog.Find(itemId) is not { } test) return "";
        if (test.Id is "Services" or "EventLog" or "WindowsMaintenance" or "Programs" or "OfficeAddins" or "MemoryScan" or "StorageScan" or "DeveloperSetup" or "SecurityEssentials")
            return Localization.CoreText.L("Cert.GroupWindowsSecurity");
        return test.Place switch
        {
            TestPlan.TestPlace.Stress => Localization.CoreText.L("Cert.GroupStress"),
            TestPlan.TestPlace.HandsOn => Localization.CoreText.L("Cert.GroupInteractive"),
            _ => Localization.CoreText.L("Cert.GroupHardwareHealth"),
        };
    }

    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static HardwareQaSnapshot Capture(
        ResultStore store,
        string machineName,
        DateTimeOffset? generated = null,
        ShopBranding? branding = null,
        string? operatingSystem = null,
        bool includeNpuWhenNotRun = false,
        PhysicalBenchQaSnapshot? physicalQa = null,
        bool simulated = false,
        HardwareQaStage stage = HardwareQaStage.Final,
        QaDraft? draft = null,
        BenchmarkRun? beforeBenchmark = null,
        BenchmarkRun? afterBenchmark = null,
        bool? cleanBootBenchmark = null,
        IReadOnlyCollection<string>? certificateItems = null,
        ModuleCatalog? catalog = null,
        IReadOnlyList<string>? changes = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        physicalQa = PhysicalBenchQaSnapshot.FromResults(store) ?? physicalQa;
        if (store.Get(ModuleSlugs.Benchmark).Payload is BenchmarkDiagnosticResults benchmarkResults)
        {
            beforeBenchmark = benchmarkResults.Before ?? beforeBenchmark;
            afterBenchmark = benchmarkResults.After ?? afterBenchmark;
        }
        var when = generated ?? DateTimeOffset.Now;
        var normBrand = branding?.Normalized();

        var hwRes = store.Get(ModuleSlugs.Osquery);
        var inv = hwRes.Report() as HardwareInventory;
        var sys = inv?.System.Items.FirstOrDefault();

        var resolvedMachine = !string.IsNullOrWhiteSpace(machineName)
            ? machineName.Trim()
            : sys is { ComputerName.Length: > 0 } cn ? cn.ComputerName
            : sys is { Hostname.Length: > 0 } hn ? hn.Hostname
            : Localization.OsTerminology.Adapt("Windows PC");

        var vendorModel = sys is not null ? HardwareInventory.VendorModel(sys.HardwareVendor, sys.HardwareModel) : "";
        if (string.IsNullOrWhiteSpace(vendorModel) && sys is not null)
            vendorModel = HardwareInventory.VendorModel(sys.BoardVendor, sys.BoardModel);
        if (string.IsNullOrWhiteSpace(vendorModel))
            vendorModel = "Not reported";

        var serial = sys is { HardwareSerial.Length: > 0 } hs && !IsPlaceholderSerial(hs.HardwareSerial)
            ? hs.HardwareSerial
            : sys is { BoardSerial.Length: > 0 } bs && !IsPlaceholderSerial(bs.BoardSerial)
                ? bs.BoardSerial
                : "Not reported";

        var cpuItem = inv?.Cpus.Items.FirstOrDefault();
        var cpuName = cpuItem is { Model.Length: > 0 } cm ? cm.Model : sys?.CpuBrand ?? "";
        var cores = cpuItem?.NumberOfCores ?? sys?.CpuPhysicalCores;
        var threads = cpuItem?.LogicalProcessors ?? sys?.CpuLogicalCores;
        var processor = string.IsNullOrWhiteSpace(cpuName)
            ? "Not reported"
            : cores is > 0 && threads is > 0
                ? $"{cpuName} ({cores}C / {threads}T)"
                : cores is > 0 ? $"{cpuName} ({cores} cores)" : cpuName;

        var memory = FormatMemorySpec(inv);
        var storage = FormatStorageSpec(inv);
        var os = !string.IsNullOrWhiteSpace(operatingSystem) ? operatingSystem.Trim() : RuntimeInformation.OSDescription;

        if (draft is not null)
        {
            static string Fallback(string current, string? saved) =>
                (string.IsNullOrWhiteSpace(current) || string.Equals(current, "Not reported", StringComparison.OrdinalIgnoreCase))
                && !string.IsNullOrWhiteSpace(saved) ? saved : current;
            vendorModel = Fallback(vendorModel, draft.ManufacturerModel);
            serial = Fallback(serial, draft.SerialNumber);
            processor = Fallback(processor, draft.Processor);
            memory = Fallback(memory, draft.Memory);
            storage = Fallback(storage, draft.Storage);
        }

        var benchmarkSummary = QaBenchmarkSummary.FromRuns(
            stage,
            beforeBenchmark,
            afterBenchmark,
            intakeBaselineRecorded: draft?.IntakeBaselineRecorded == true,
            cleanBoot: cleanBootBenchmark);

        if (benchmarkSummary is null && beforeBenchmark is null && afterBenchmark is null && draft?.Benchmark is { Metrics.Count: > 0 } savedBench)
        {
            // Offline draft fallback only when stage matches (never carry an Intake "baseline" summary onto Final before After runs).
            if (draft.Stage == stage && !(stage == HardwareQaStage.Final && string.Equals(savedBench.Mode, "baseline", StringComparison.OrdinalIgnoreCase)))
                benchmarkSummary = savedBench;
        }

        var allowedCertItems = certificateItems is null
            ? null
            : new HashSet<string>(certificateItems, StringComparer.OrdinalIgnoreCase);
        if (allowedCertItems?.Contains("benchmark") == false)
            benchmarkSummary = null;

        var items = new List<HardwareQaItem>
        {
            BuildSimpleItem("hardware", TestNames.ForCertItem("hardware"), hwRes,
                inv is { CoreFailedSections: 0 } ? $"{vendorModel} · S/N {serial}" : null),
            BuildAreaItem("battery", TestNames.ForCertItem("battery"), store.Get(ModuleSlugs.BatteryPower)),
            BuildAreaItem("smart", TestNames.ForCertItem("smart"), store.Get(ModuleSlugs.DriveHealth)),
            BuildSensorsItem(store.Get(ModuleSlugs.Sensors)),
            BuildStabilityItem(store),
            BuildSimpleItem("cpu-stress", TestNames.ForCertItem("cpu-stress"), store.Get(ModuleSlugs.CpuStress)),
            BuildSimpleItem("ram-test", TestNames.ForCertItem("ram-test"), store.Get(ModuleSlugs.MemoryTest)),
            BuildDiskSpeedItem(store.Get(ModuleSlugs.DiskSpeed)),
            BuildSimpleItem("gpu-stress", TestNames.ForCertItem("gpu-stress"), store.Get(ModuleSlugs.GpuStress)),
            BuildAudioItem(store.Get(ModuleSlugs.SpeakerToMic), store.Get(ModuleSlugs.MicToSpeaker)),
            BuildSimpleItem("webcam", TestNames.ForCertItem("webcam"), store.Get(ModuleSlugs.Webcam)),
        };

        // The certificate starts a new group heading whenever the group changes, so the interactive tests stay together after
        // the audio and camera rows.
        items.AddRange(new[]
        {
            BuildKeyboardItem(physicalQa),
            BuildDisplayItem(physicalQa),
        });

        // The checks added to the QA page later appear only once they have a result, so a certificate from a run without them
        // doesn't list a row of "not run" items.
        var hardwareIndex = items.FindIndex(i => i.Id == "stability") + 1;
        var addedHardware = RanOnly(
            BuildAddedItem("usb", TestNames.ForCertItem("usb"), store.Get(ModuleSlugs.UsbPorts)),
            BuildAddedItem("displays", TestNames.ForCertItem("displays"), store.Get(ModuleSlugs.Displays)),
            BuildAddedItem("device-sensors", TestNames.ForCertItem("device-sensors"), store.Get(ModuleSlugs.DeviceSensors)),
            BuildAddedItem("drive-self-test", TestNames.ForCertItem("drive-self-test"), store.Get(ModuleSlugs.DriveSelfTest)),
            BuildAddedItem("cooling", TestNames.ForCertItem("cooling"), store.Get(ModuleSlugs.Cooling))).ToList();
        items.InsertRange(hardwareIndex, addedHardware);

        if (benchmarkSummary is not null)
        {
            items.Insert(hardwareIndex + addedHardware.Count, BuildBenchmarkItem(benchmarkSummary));
        }

        items.InsertRange(items.FindIndex(i => i.Id == "gpu-stress") + 1, RanOnly(
            BuildAddedItem("gpu-memory", TestNames.ForCertItem("gpu-memory"), store.Get(ModuleSlugs.GpuMemory))));

        // The NPU row closes the stress group, after the GPU rows.
        var npu = store.Get(ModuleSlugs.NpuTest);
        var stressGroupLabel = Localization.CoreText.L("Cert.GroupStress");
        if (includeNpuWhenNotRun || npu.Status != DiagnosticStatus.NotRun)
            items.Insert(items.FindLastIndex(i => GroupLabelFor(i.Id) == stressGroupLabel) + 1, BuildSimpleItem("npu", TestNames.ForCertItem("npu"), npu));
        items.InsertRange(items.FindIndex(i => i.Id == "display") + 1, RanOnly(
            BuildPointerItem(physicalQa),
            BuildAddedItem("charger", TestNames.ForCertItem("charger"), store.Get(ModuleSlugs.ChargerReplug)),
            BuildAddedItem("usb-port", TestNames.ForCertItem("usb-port"), store.Get(ModuleSlugs.UsbPortCheck)),
            BuildAddedItem("video-output", TestNames.ForCertItem("video-output"), store.Get(ModuleSlugs.DisplayOutputCheck)),
            BuildAddedItem("ethernet", TestNames.ForCertItem("ethernet"), store.Get(ModuleSlugs.EthernetPort)),
            BuildAddedItem("fingerprint", TestNames.ForCertItem("fingerprint"), store.Get(ModuleSlugs.FingerprintReader)),
            BuildAddedItem("mic-to-speaker", TestNames.ForCertItem("mic-to-speaker"), store.Get(ModuleSlugs.MicToSpeaker)),
            BuildAddedItem("sound-check", TestNames.ForCertItem("sound-check"), store.Get(ModuleSlugs.SoundCheck)),
            BuildAddedItem("audio-devices", TestNames.ForCertItem("audio-devices"), store.Get(ModuleSlugs.AudioDevices))));

        items.Add(BuildAreaItem("drivers", TestNames.ForCertItem("drivers"), store.Get(ModuleSlugs.DeviceDrivers)));
        items.Add(BuildIntegrityItem(store.Get(ModuleSlugs.WindowsIntegrity)));
        items.Add(BuildSecurityItem(store.Get(ModuleSlugs.SecurityAudit)));

        var skipDraftBenchmark = benchmarkSummary is null
            && stage == HardwareQaStage.Final
            && (draft?.IntakeBaselineRecorded == true || string.Equals(draft?.Benchmark?.Mode, "baseline", StringComparison.OrdinalIgnoreCase));

        if (allowedCertItems is not null)
        {
            foreach (var test in TestPlan.TestCatalog.All)
            {
                if (test.CertItem is not null) continue;
                var certIdKey = TestPlan.TestCatalog.EffectiveCertItemId(test);
                if (!allowedCertItems.Contains(certIdKey)) continue;
                var res = store.Get(test.Id);
                if (res.Status == DiagnosticStatus.NotRun) continue;
                var row = BuildAddedItem(certIdKey, TestNames.ForTest(test), res);
                var grp = GroupLabelFor(certIdKey);
                var insertAt = items.FindLastIndex(x => GroupLabelFor(x.Id) == grp);
                if (insertAt >= 0) items.Insert(insertAt + 1, row);
                else items.Add(row);
            }
        }

        if (draft is { Items.Count: > 0 })
        {
            var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < items.Count; i++)
            {
                present.Add(items[i].Id);
                if (skipDraftBenchmark && string.Equals(items[i].Id, "benchmark", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (items[i].Status == DiagnosticStatus.NotRun
                    && draft.Items.TryGetValue(items[i].Id, out var saved)
                    && HardwareQaSnapshot.ShouldShowOnReport(saved))
                {
                    items[i] = saved;
                }
            }
            foreach (var saved in draft.Items.Values.Where(HardwareQaSnapshot.ShouldShowOnReport))
            {
                if (skipDraftBenchmark && string.Equals(saved.Id, "benchmark", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!present.Add(saved.Id)) continue;
                var grp = !string.IsNullOrWhiteSpace(saved.Group) ? saved.Group : GroupLabelFor(saved.Id);
                var insertAt = items.FindLastIndex(x => GroupLabelFor(x.Id) == grp);
                if (insertAt >= 0) items.Insert(insertAt + 1, saved);
                else items.Add(saved);
            }
        }

        if (allowedCertItems is not null)
            items.RemoveAll(i => !allowedCertItems.Contains(i.Id));

        for (var i = 0; i < items.Count; i++)
        {
            var itemName = TestNames.ForCertItem(items[i].Id, catalog);
            items[i] = items[i] with
            {
                Label = itemName == items[i].Id ? items[i].Label : itemName,
                Group = GroupLabelFor(items[i].Id),
            };
        }

        // The charts come straight from the latest results, so a list of what belongs on this certificate has to hold for them too.
        var stressCharts = CaptureStressCharts(store, items, draft);
        if (allowedCertItems is not null)
            stressCharts.RemoveAll(c => !allowedCertItems.Contains(c.ItemId));

        var verdict = ComputeVerdict(items);
        var digestHex = ComputeVerificationHash(when, resolvedMachine, vendorModel, serial, verdict, items, benchmarkSummary);
        var shortHash = digestHex[..12].ToUpperInvariant();
        // A simulated PC's certificate must never pass for a real one: its id starts with SIM- and the QR says so.
        var certId = $"{(simulated ? "SIM-" : "")}QA-{when.UtcDateTime:yyyyMMdd}-{digestHex[..6].ToUpperInvariant()}";
        var qrPayload = BuildQrPayload(certId, shortHash, vendorModel, resolvedMachine, serial, verdict, when, normBrand, simulated);

        return new HardwareQaSnapshot(
            CertificateId: certId,
            VerificationHash: digestHex,
            QrPayload: qrPayload,
            Generated: when,
            MachineName: resolvedMachine,
            ManufacturerModel: vendorModel,
            SerialNumber: serial,
            Processor: processor,
            Memory: memory,
            Storage: storage,
            OperatingSystem: os,
            Verdict: verdict,
            Items: items,
            Branding: normBrand,
            Simulated: simulated,
            Stage: stage,
            Benchmark: benchmarkSummary,
            StressCharts: stressCharts.Count > 0 ? stressCharts : null,
            Changes: changes is { Count: > 0 } ? changes : null);
    }

    private static HardwareQaItem BuildBenchmarkItem(QaBenchmarkSummary summary)
    {
        var summaryText = summary.OverallPercent is { } pct && Math.Abs(pct) >= 1
            ? pct >= 0
                ? $"Overall {pct.ToString("0", CultureInfo.InvariantCulture)}% faster · {summary.Headline}"
                : $"Overall {Math.Abs(pct).ToString("0", CultureInfo.InvariantCulture)}% slower · {summary.Headline}"
            : summary.Headline ?? $"{summary.Metrics.Count} performance metrics recorded";
        return new HardwareQaItem("benchmark", TestNames.ForCertItem("benchmark"), DiagnosticStatus.Ok, summaryText, Group: "Performance", Ran: true);
    }

    public const string EmbeddedSnapshotMetaName = "rpcd-qa-snapshot";

    private static readonly JsonSerializerOptions SnapshotJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    /// <summary>
    /// Serializes a <see cref="HardwareQaSnapshot"/> (excluding local shop branding) to JSON for publishing on the Admin portal.
    /// </summary>
    public static string ToSnapshotJson(HardwareQaSnapshot s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var payload = new
        {
            s.CertificateId,
            s.VerificationHash,
            s.Generated,
            s.MachineName,
            s.ManufacturerModel,
            s.SerialNumber,
            s.Processor,
            s.Memory,
            s.Storage,
            s.OperatingSystem,
            s.Simulated,
            Stage = s.Stage.ToString(),
            Verdict = s.Verdict.ToString(),
            s.Benchmark,
            Items = s.Items.Where(HardwareQaSnapshot.ShouldShowOnReport).Select(i => new
            {
                i.Id,
                i.Label,
                Status = i.Status.ToString(),
                i.Summary,
                i.Cancelled,
                i.Group,
            }).ToArray(),
            StressCharts = s.StressCharts is { Count: > 0 } charts
                ? charts.Select(c => new
                {
                    c.Id,
                    c.ItemId,
                    c.Title,
                    Status = c.Status.ToString(),
                    c.Summary,
                    c.SecondaryUnit,
                    c.LoadStartSeconds,
                    c.LoadEndSeconds,
                    c.Series,
                }).ToArray()
                : null,
            s.Changes,
        };
        return JsonSerializer.Serialize(payload, SnapshotJsonOptions);
    }

    /// <summary>
    /// Reads back a certificate or intake report this app saved, so publishing sends that very document: building it again gives another
    /// id (it covers the time), and the saved copy's QR code would lead nowhere. Null when the file is gone or isn't one of ours.
    /// </summary>
    public static SavedQaCertificate? ReadSaved(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            var html = File.ReadAllText(path);
            var marker = $"<meta name=\"{EmbeddedSnapshotMetaName}\" content=\"";
            var start = html.IndexOf(marker, StringComparison.Ordinal);
            if (start < 0) return null;
            start += marker.Length;
            var end = html.IndexOf('"', start);
            if (end < 0) return null;
            var json = Encoding.UTF8.GetString(Convert.FromBase64String(html[start..end]));
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            string Text(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            var id = Text("certificateId");
            var hash = Text("verificationHash");
            if (id.Length == 0 || hash.Length == 0 || !Enum.TryParse<HardwareQaVerdict>(Text("verdict"), out var verdict) || !Enum.IsDefined(verdict)) return null;
            return new SavedQaCertificate(html, json, id, hash, Text("machineName"), Text("manufacturerModel"), Text("serialNumber"), verdict);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or JsonException or InvalidOperationException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    public static string BuildHtml(HardwareQaSnapshot s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var b = s.Branding?.Normalized();
        var certTitle = s.Stage == HardwareQaStage.Intake ? "Intake Diagnostic Report" : Localization.CoreText.L("Cert.Title");
        var shopTitle = b?.ShopName is { Length: > 0 } sn ? sn : certTitle;
        var hasPerfSection = s.Benchmark is { Metrics.Count: > 0 };
        var visibleItems = s.Items
            .Where(i => HardwareQaSnapshot.ShouldShowOnReport(i) && !(hasPerfSection && string.Equals(i.Id, "benchmark", StringComparison.OrdinalIgnoreCase)))
            .ToList();
        var issuesFound = s.ErrorCount + s.WarningCount;
        var (badgeBg, badgeBorder, badgeFg, verdictTitle, verdictSub) = s.Stage == HardwareQaStage.Intake
            ? issuesFound > 0
                ? ("#fffbeb", "#f59e0b", "#92400e",
                    $"INTAKE REPORT — {(issuesFound == 1 ? "1 ISSUE FOUND" : $"{issuesFound} ISSUES FOUND")}",
                    $"Baseline recorded before repair · {s.TestedCount} {(s.TestedCount == 1 ? "subsystem" : "subsystems")} checked ({s.PassedCount} passed, {issuesFound} needing attention)")
                : ("#f8fafc", "#94a3b8", "#334155",
                    "INTAKE REPORT — NO ISSUES FOUND",
                    $"Baseline recorded before repair · {s.TestedCount} {(s.TestedCount == 1 ? "subsystem" : "subsystems")} checked")
            : s.Verdict switch
        {
            HardwareQaVerdict.CertifiedPass => (
                "#ecfdf5", "#10b981", "#065f46",
                Localization.CoreText.L("Cert.VerdictPass"),
                Localization.CoreText.L("Cert.VerdictPassSub", s.PassedCount, s.TestedCount)),
            HardwareQaVerdict.PassedWithNotes => (
                "#fffbeb", "#f59e0b", "#92400e",
                Localization.CoreText.L("Cert.VerdictNotes"),
                s.WarningCount == 1
                    ? Localization.CoreText.L("Cert.VerdictNotesSubOne", s.PassedCount)
                    : Localization.CoreText.L("Cert.VerdictNotesSubMany", s.PassedCount, s.WarningCount)),
            HardwareQaVerdict.AttentionRequired => (
                "#fef2f2", "#ef4444", "#991b1b",
                Localization.CoreText.L("Cert.VerdictAttention"),
                s.ErrorCount == 1
                    ? Localization.CoreText.L("Cert.VerdictAttentionSubOne")
                    : Localization.CoreText.L("Cert.VerdictAttentionSubMany", s.ErrorCount)),
            _ => (
                "#f8fafc", "#94a3b8", "#334155",
                Localization.CoreText.L("Cert.VerdictIntake"),
                Localization.CoreText.L("Cert.VerdictIntakeSub", s.TestedCount, Math.Max(visibleItems.Count, s.TestedCount))),
        };

        var qrSvg = QrCodeSvg.Render(s.QrPayload, quietZoneModules: 2, ariaLabel: Localization.CoreText.L("Cert.QrAriaLabel", s.CertificateId));
        var embeddedSnapshotB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(ToSnapshotJson(s)));
        var sb = new StringBuilder(15_000);

        sb.Append("<!DOCTYPE html><html lang=\"").Append(E(Localization.SupportedLanguages.CurrentCode)).Append("\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
          .Append("<meta name=\"").Append(EmbeddedSnapshotMetaName).Append("\" content=\"").Append(embeddedSnapshotB64).Append("\">")
          .Append("<title>").Append(E(shopTitle)).Append(" – ").Append(E(s.ManufacturerModel != "Not reported" ? s.ManufacturerModel : s.MachineName)).Append(" (").Append(E(s.CertificateId)).Append(")</title><style>")
          .Append("@page{size:auto;margin:10mm}")
          .Append("*{box-sizing:border-box}body{overflow-x:hidden;font-family:Segoe UI,\"Yu Gothic UI\",Meiryo,system-ui,-apple-system,sans-serif;color:#111827;max-width:860px;margin:20px auto;padding:0 18px;line-height:1.4;background:#fff}")
          .Append(".cert-shell{overflow:hidden;border:2px solid #e5e7eb;border-radius:14px;padding:20px 22px}")
          .Append(".top-row{display:flex;justify-content:space-between;align-items:flex-start;gap:18px;border-bottom:1px solid #e5e7eb;padding-bottom:14px;margin-bottom:14px}")
          .Append(".brand-block{display:flex;align-items:center;gap:14px;min-width:0}")
          .Append(".shop-logo{max-height:54px;max-width:160px;object-fit:contain;border-radius:6px}")
          .Append("h1{font-size:21px;margin:0;line-height:1.2}.sub{color:#4b5563;font-size:12.5px;margin-top:3px}")
          .Append(".qr-card{display:flex;align-items:center;gap:10px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;padding:8px 10px;width:270px;flex-shrink:0}")
          .Append(".qr-box{width:84px;height:84px;flex-shrink:0}.qr-box svg{width:100%;height:100%;display:block}")
          .Append(".qr-meta{font-size:11px;color:#374151;width:155px;overflow:hidden}.qr-id{font-weight:700;font-family:Consolas,monospace;font-size:12px;color:#111827}")
          .Append(".verdict{display:flex;justify-content:space-between;align-items:center;gap:12px;border-radius:10px;padding:12px 16px;margin-bottom:14px;background:")
          .Append(badgeBg).Append(";border:1.5px solid ").Append(badgeBorder).Append(";color:").Append(badgeFg).Append('}')
          .Append(".verdict strong{font-size:17px;letter-spacing:.02em;display:block}.verdict span{font-size:13px}")
          .Append(".specs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:10px 14px;margin-bottom:14px;font-size:12.5px}")
          .Append(".spec-k{font-size:10.5px;text-transform:uppercase;letter-spacing:.04em;color:#64748b;font-weight:600}.spec-v{font-weight:600;color:#0f172a;overflow-wrap:anywhere}")
          .Append(".perf-line{display:flex;align-items:baseline;gap:4px 12px;flex-wrap:wrap;background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;padding:8px 14px;margin-bottom:14px;font-size:13px}.perf-line span:last-child{margin-left:auto;color:#475569;font-size:12px}")
          .Append(".speed-lead{margin:0 0 12px;font-size:17px;font-weight:700}.speed-table{font-size:13px}.speed-table td{vertical-align:top}.speed-table .sub{font-size:11.5px;margin-top:1px}")
          .Append(".speed-table th:nth-child(1),.speed-table td:nth-child(1){width:46%}.speed-table th:nth-child(n+2),.speed-table td:nth-child(n+2){width:18%;text-align:right}.speed-table tr{break-inside:avoid;page-break-inside:avoid}")
          .Append(".speed-table.speed-once th:nth-child(1),.speed-table.speed-once td:nth-child(1){width:72%}.speed-table.speed-once th:nth-child(2),.speed-table.speed-once td:nth-child(2){width:28%}")
          .Append(".speed-changes h2{font-size:15px;margin:16px 0 6px}.speed-changes ul{margin:0;padding-left:20px;font-size:13px}.speed-note{margin:14px 0 0}")
          .Append(".perf-better{color:#065f46;font-weight:700}.perf-worse{color:#991b1b;font-weight:700}.perf-same{color:#475569}")
          .Append("table{width:100%;table-layout:fixed;border-collapse:collapse;font-size:12.5px}")
          .Append("th:nth-child(1),td:nth-child(1){width:32%}th:nth-child(2),td:nth-child(2){width:16%}th:nth-child(3),td:nth-child(3){width:52%}")
          .Append("th{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#6b7280;background:#f9fafb;text-align:left;padding:6px 8px;border-bottom:1px solid #e5e7eb;vertical-align:middle}")
          .Append("td{text-align:left;padding:6px 8px;border-bottom:1px solid #e5e7eb;vertical-align:middle;overflow-wrap:anywhere;word-break:break-word;overflow:hidden}")
          .Append(".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}")
          .Append(".pill-ok{background:#d1fae5;color:#065f46}.pill-warn{background:#fef3c7;color:#92400e}.pill-err{background:#fee2e2;color:#991b1b}.pill-na{background:#f1f5f9;color:#475569}")
          .Append(".qa-group-row td{background:#f1f5f9;color:#475569;font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;padding:4px 8px;border-top:1px solid #cbd5e1;border-bottom:1px solid #e2e8f0}")
          .Append(".notes{background:#f8fafc;border-left:3px solid #3b82f6;padding:8px 12px;margin-top:12px;font-size:12.5px;border-radius:0 8px 8px 0}")
          .Append(".footer{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;margin-top:14px;padding-top:10px;border-top:1px solid #e5e7eb;font-size:11.5px;color:#4b5563}")
          .Append(".hash{font-family:Consolas,monospace;font-size:10.5px;color:#6b7280}")
          .Append(".cert-page-2{margin-top:20px}")
          .Append(".page-badge{background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;padding:8px 12px;text-align:right;flex-shrink:0;font-size:11.5px;color:#334155}")
          .Append(".page-badge strong{display:block;font-family:Consolas,monospace;font-size:12px;color:#0f172a}")
          .Append(".stress-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}")
          .Append(".stress-card{background:#fafafa;border:1px solid #e2e8f0;border-radius:10px;padding:10px 12px;break-inside:avoid;page-break-inside:avoid}")
          .Append(".stress-card-wide{grid-column:1/-1}")
          .Append(".stress-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:3px}")
          .Append(".stress-title{font-weight:700;font-size:13px;color:#0f172a;overflow-wrap:anywhere}")
          .Append(".stress-badges{display:flex;align-items:center;gap:6px;flex-shrink:0}")
          .Append(".stress-dur{font-size:11px;color:#475569;font-weight:600;font-family:Consolas,monospace}")
          .Append(".stress-sum{font-size:11.5px;color:#4b5563;margin-bottom:6px;overflow-wrap:anywhere}")
          .Append(".stress-svg{width:100%;height:auto;display:block;background:#fff;border:1px solid #e2e8f0;border-radius:6px}")
          .Append(".stress-legend{display:flex;flex-wrap:wrap;gap:4px 12px;margin-top:6px;font-size:11px;color:#475569}")
          .Append("@media (max-width:680px){.stress-grid{grid-template-columns:1fr}}")
          .Append("@media print{body{margin:0;padding:0}.cert-shell{border-width:1.5px;padding:14px 16px}.cert-page-2{margin-top:0;break-before:page;page-break-before:always}.stress-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}}")
          .Append("</style></head><body><div class=\"cert-shell\" data-testid=\"qa-certificate\">");

        // Header: Shop Branding + Scannable QR Badge
        sb.Append("<div class=\"top-row\"><div class=\"brand-block\" data-testid=\"qa-brand-header\">");
        if (b?.SafeLogoDataUri is { } logo)
            sb.Append("<img class=\"shop-logo\" data-testid=\"qa-shop-logo\" src=\"").Append(E(logo)).Append("\" alt=\"").Append(E(b.ShopName ?? Localization.CoreText.L("Report.ShopLogoAlt"))).Append("\">");
        sb.Append("<div><h1>").Append(E(b?.ShopName is { Length: > 0 } n ? $"{n} — {certTitle}" : certTitle)).Append("</h1>");
        var contactParts = BuildContactParts(b);
        if (contactParts.Count > 0)
            sb.Append("<div class=\"sub\">").Append(string.Join(" · ", contactParts)).Append("</div>");
        sb.Append("<div class=\"sub\">").Append(E(Localization.CoreText.L("Cert.Issued", s.Generated.ToString("yyyy-MM-dd HH:mm zzz", System.Globalization.CultureInfo.InvariantCulture))));
        if (b?.TechnicianName is { Length: > 0 } tech)
        {
            var cleanTech = tech.Trim();
            const string aiSuffix = " (AI connector)";
            if (cleanTech.EndsWith(aiSuffix, StringComparison.OrdinalIgnoreCase))
                cleanTech = cleanTech[..^aiSuffix.Length].Trim();
            if (cleanTech.Length > 0)
                sb.Append(" · ").Append(E(Localization.CoreText.L("Cert.VerifiedBy", cleanTech)));
        }
        sb.Append("</div></div></div>");

        sb.Append("<div class=\"qr-card\" data-testid=\"qa-qr-badge\"><div class=\"qr-box\">").Append(qrSvg).Append("</div><div class=\"qr-meta\">")
          .Append("<div class=\"qr-id\" data-testid=\"qa-cert-id\">").Append(E(s.CertificateId)).Append("</div>")
          .Append("<div>").Append(E(Localization.CoreText.L("Cert.QrScanCaption"))).Append("</div>")
          .Append("<div class=\"hash\">SHA-256: ").Append(E(s.VerificationHash[..12].ToUpperInvariant())).Append("</div>")
          .Append("</div></div></div>");

        if (s.Simulated)
            sb.Append(SimulatedStamp.Html("qa-simulated-stamp"));

        // Verdict Banner
        sb.Append("<div class=\"verdict\" data-testid=\"qa-verdict\"><div><strong>").Append(E(verdictTitle)).Append("</strong><span>")
          .Append(E(verdictSub)).Append("</span></div></div>");

        // Hardware Identity Grid
        sb.Append("<div class=\"specs\" data-testid=\"qa-specs\">")
          .Append("<div><div class=\"spec-k\">").Append(E(Localization.CoreText.L("Cert.SpecModel"))).Append("</div><div class=\"spec-v\">").Append(E(s.ManufacturerModel)).Append("</div></div>")
          .Append("<div><div class=\"spec-k\">").Append(E(Localization.CoreText.L("Cert.SpecSerial"))).Append("</div><div class=\"spec-v\" data-testid=\"qa-serial\">").Append(E(s.SerialNumber)).Append("</div></div>")
          .Append("<div><div class=\"spec-k\">").Append(E(Localization.CoreText.L("Cert.SpecComputerName"))).Append("</div><div class=\"spec-v\">").Append(E(s.MachineName)).Append("</div></div>")
          .Append("<div><div class=\"spec-k\">").Append(E(Localization.CoreText.L("Cert.SpecProcessor"))).Append("</div><div class=\"spec-v\">").Append(E(s.Processor)).Append("</div></div>")
          .Append("<div><div class=\"spec-k\">").Append(E(Localization.CoreText.L("Cert.SpecMemory"))).Append("</div><div class=\"spec-v\">").Append(E(s.Memory)).Append("</div></div>")
          .Append("<div><div class=\"spec-k\">").Append(E(Localization.CoreText.L("Cert.SpecStorage"))).Append("</div><div class=\"spec-v\">").Append(E(s.Storage)).Append("</div></div>")
          .Append("</div>");

        // Speed in one line; every measurement is on its own page.
        var pages = 1 + (hasPerfSection ? 1 : 0) + (s.StressCharts is { Count: > 0 } ? 1 : 0);
        if (hasPerfSection && s.Benchmark is { } bench)
        {
            sb.Append("<div class=\"perf-line\" data-testid=\"qa-performance\" data-perf-mode=\"").Append(E(bench.Mode)).Append("\"><strong>")
              .Append(E(Localization.CoreText.L("Cert.Speed"))).Append("</strong><span data-testid=\"qa-performance-overall\" class=\"").Append(SpeedClass(bench)).Append("\">")
              .Append(E(SpeedText(bench))).Append("</span><span>").Append(E(Localization.CoreText.L("Cert.SeePage", 2))).Append("</span></div>");
        }

        // Subsystem Verification Table; none when only the speed was measured
        if (visibleItems.Count > 0) sb.Append("<table data-testid=\"qa-items-table\"><thead><tr><th>").Append(E(Localization.CoreText.L("Cert.ColSubsystem")))
          .Append("</th><th>").Append(E(Localization.CoreText.L("Cert.ColStatus")))
          .Append("</th><th>").Append(E(Localization.CoreText.L("Cert.ColMeasuredResult"))).Append("</th></tr></thead><tbody>");
        string? currentGroup = null;
        foreach (var item in visibleItems)
        {
            var group = !string.IsNullOrWhiteSpace(item.Group) ? item.Group : GroupLabelFor(item.Id);
            if (!string.IsNullOrWhiteSpace(group) && !string.Equals(group, currentGroup, StringComparison.Ordinal))
            {
                currentGroup = group;
                sb.Append("<tr class=\"qa-group-row\" data-qa-group=\"").Append(E(group)).Append("\"><td colspan=\"3\">").Append(E(group)).Append("</td></tr>");
            }
            var (pillCls, pillText) = PillFor(item.Status, item.Cancelled);
            sb.Append("<tr data-qa-item=\"").Append(E(item.Id)).Append("\"><td><strong>").Append(E(item.Label)).Append("</strong></td>")
              .Append("<td><span class=\"pill ").Append(pillCls).Append("\">").Append(E(pillText)).Append("</span></td>")
              .Append("<td>").Append(E(item.Summary)).Append("</td></tr>");
        }
        if (visibleItems.Count > 0) sb.Append("</tbody></table>");

        if (b?.TechnicianNotes is { Length: > 0 } notes)
        {
            sb.Append("<div class=\"notes\" data-testid=\"qa-tech-notes\"><strong>").Append(E(Localization.CoreText.L("Cert.TechNotesLabel"))).Append("</strong> ").Append(E(notes)).Append("</div>");
        }

        var generatedBy = b?.ShopName is { Length: > 0 } shop ? $"{shop} (Remote PC Diagnostics)" : "Remote PC Diagnostics";
        sb.Append("<div class=\"footer\"><div>");
        if (b?.WarrantyFooter is { Length: > 0 } warranty)
            sb.Append("<div data-testid=\"qa-warranty\"><strong>").Append(E(warranty)).Append("</strong></div>");
        sb.Append("<div>").Append(E(Localization.CoreText.L("Cert.GeneratedLocallyBy", s.OperatingSystem, generatedBy))).Append("</div></div>")
          .Append("<div class=\"hash\">").Append(E(Localization.CoreText.L("Cert.DigestLabel", s.VerificationHash[..24]))).Append("</div></div>")
          .Append("</div>");

        if (hasPerfSection)
            RenderSpeedPageHtml(sb, s, b, generatedBy, s.Benchmark!, pages);
        if (s.StressCharts is { Count: > 0 } stressCharts)
            RenderStressAppendixHtml(sb, s, b, generatedBy, stressCharts, pages);

        sb.Append("</body></html>");

        return sb.ToString();
    }

    private static (string PillClass, string PillText) PillFor(DiagnosticStatus status, bool cancelled = false) =>
        cancelled
            ? ("pill-na", Localization.CoreText.L("Cert.PillStopped"))
            : status switch
            {
                DiagnosticStatus.Ok => ("pill-ok", Localization.CoreText.L("Cert.PillPass")),
                DiagnosticStatus.Warning => ("pill-warn", Localization.CoreText.L("Cert.PillNote")),
                DiagnosticStatus.Error => ("pill-err", Localization.CoreText.L("Cert.PillFail")),
                DiagnosticStatus.Running => ("pill-na", Localization.CoreText.L("Cert.PillRunning")),
                _ => ("pill-na", Localization.CoreText.L("Cert.PillNotRun")),
            };

    public const int MaxCertificateChartPoints = 90;

    private static List<QaStressChart> CaptureStressCharts(ResultStore store, IReadOnlyList<HardwareQaItem> items, QaDraft? draft)
    {
        var charts = new List<QaStressChart>();
        var itemsById = items.ToDictionary(i => i.Id, StringComparer.OrdinalIgnoreCase);
        var liveTouchedItemIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        static bool IsCompletedResult(DiagnosticResult r) =>
            r.Status is DiagnosticStatus.Ok or DiagnosticStatus.Warning or DiagnosticStatus.Error
            && !r.Cancelled
            && !CheckRows.IsCouldNotRun(r)
            && !CheckEnableRules.IsTurnedOff(r);

        static bool HasChartableSamples(StressThermalSeries? s) =>
            s?.Samples is { Count: >= 2 } pts && pts.Any(p => p.PrimaryTempC is not null || p.SecondaryTempC is not null);

        string ItemSummary(string itemId, string fallback) =>
            itemsById.TryGetValue(itemId, out var it) && !string.IsNullOrWhiteSpace(it.Summary) ? it.Summary : fallback;

        void TryAddSingle(string itemId, string slug)
        {
            var r = store.Get(slug);
            if (r.Status != DiagnosticStatus.NotRun)
                liveTouchedItemIds.Add(itemId);
            if (!IsCompletedResult(r))
                return;
            if ((r.Report() as IThermalSeriesReport)?.ThermalSeries is { } series && HasChartableSamples(series))
            {
                var title = itemsById.TryGetValue(itemId, out var it) ? it.Label : itemId;
                charts.Add(new QaStressChart(itemId, itemId, title, r.Status, ItemSummary(itemId, r.Message), DownsampleSeries(series)));
            }
        }

        TryAddSingle("cpu-stress", ModuleSlugs.CpuStress);
        TryAddSingle("ram-test", ModuleSlugs.MemoryTest);
        TryAddSingle("disk-speed", ModuleSlugs.DiskSpeed);

        // GPU stress (supports single or multi-GPU machines)
        var gpuMain = store.Get(ModuleSlugs.GpuStress);
        if (gpuMain.Status != DiagnosticStatus.NotRun)
            liveTouchedItemIds.Add("gpu-stress");
        var gpuBaseLabel = itemsById.TryGetValue("gpu-stress", out var gpuItem) ? gpuItem.Label : TestNames.ForCertItem("gpu-stress");
        var gpuInstances = store.InstancesOf(ModuleSlugs.GpuStress)
            .Where(r => IsCompletedResult(r) && HasChartableSamples((r.Report() as IThermalSeriesReport)?.ThermalSeries))
            .ToList();
        if (gpuInstances.Count >= 2)
        {
            for (var idx = 0; idx < gpuInstances.Count; idx++)
            {
                var inst = gpuInstances[idx];
                var rep = inst.Report();
                var series = ((IThermalSeriesReport)rep!).ThermalSeries!;
                var adapter = rep is GpuStressReport gr && !string.IsNullOrWhiteSpace(gr.AdapterName) ? gr.AdapterName : $"GPU #{idx + 1}";
                charts.Add(new QaStressChart(
                    $"gpu-stress-{idx + 1}",
                    "gpu-stress",
                    $"{gpuBaseLabel} — {adapter}",
                    inst.Status,
                    string.IsNullOrWhiteSpace(inst.Message) ? ItemSummary("gpu-stress", "") : inst.Message,
                    DownsampleSeries(series)));
            }
        }
        else if (IsCompletedResult(gpuMain) && (gpuMain.Report() as IThermalSeriesReport)?.ThermalSeries is { } gpuSeries && HasChartableSamples(gpuSeries))
        {
            var title = gpuMain.Report() is GpuStressReport gr && !string.IsNullOrWhiteSpace(gr.AdapterName)
                ? $"{gpuBaseLabel} ({gr.AdapterName})"
                : gpuBaseLabel;
            charts.Add(new QaStressChart("gpu-stress", "gpu-stress", title, gpuMain.Status, ItemSummary("gpu-stress", gpuMain.Message), DownsampleSeries(gpuSeries)));
        }

        // NPU stress (supports single or multi-NPU machines)
        var npuRes = store.Get(ModuleSlugs.NpuTest);
        if (npuRes.Status != DiagnosticStatus.NotRun)
            liveTouchedItemIds.Add("npu");
        if (IsCompletedResult(npuRes))
        {
            var npuBaseLabel = itemsById.TryGetValue("npu", out var npuItem) ? npuItem.Label : TestNames.ForCertItem("npu");
            if (npuRes.Report() is Npu.NpuTestReport npuRep && npuRep.Overall != Npu.NpuVerdict.NoNpu)
            {
                var devWithSeries = npuRep.Devices.Where(d => HasChartableSamples(d.ThermalSeries)).ToList();
                if (devWithSeries.Count >= 2)
                {
                    for (var idx = 0; idx < devWithSeries.Count; idx++)
                    {
                        var d = devWithSeries[idx];
                        var devStatus = d.Verdict switch
                        {
                            Npu.NpuVerdict.Pass => DiagnosticStatus.Ok,
                            Npu.NpuVerdict.NoNpu or Npu.NpuVerdict.NoAdapter or Npu.NpuVerdict.Slow or Npu.NpuVerdict.SmokeOnly => DiagnosticStatus.Warning,
                            _ => DiagnosticStatus.Error,
                        };
                        var devName = !string.IsNullOrWhiteSpace(d.Device.Name) ? d.Device.Name : $"NPU #{idx + 1}";
                        charts.Add(new QaStressChart($"npu-{idx + 1}", "npu", $"{npuBaseLabel} — {devName}", devStatus, d.Message, DownsampleSeries(d.ThermalSeries!)));
                    }
                }
                else if (devWithSeries.Count == 1)
                {
                    var d = devWithSeries[0];
                    var title = !string.IsNullOrWhiteSpace(d.Device.Name) ? $"{npuBaseLabel} ({d.Device.Name})" : npuBaseLabel;
                    charts.Add(new QaStressChart("npu", "npu", title, npuRes.Status, d.Message, DownsampleSeries(d.ThermalSeries!)));
                }
                else if (HasChartableSamples(npuRep.ThermalSeries))
                {
                    charts.Add(new QaStressChart("npu", "npu", npuBaseLabel, npuRes.Status, ItemSummary("npu", npuRes.Message), DownsampleSeries(npuRep.ThermalSeries!)));
                }
            }
            else if ((npuRes.Report() as IThermalSeriesReport)?.ThermalSeries is { } genericNpuSeries && HasChartableSamples(genericNpuSeries))
            {
                charts.Add(new QaStressChart("npu", "npu", npuBaseLabel, npuRes.Status, ItemSummary("npu", npuRes.Message), DownsampleSeries(genericNpuSeries)));
            }
        }

        // Cooling & fan response (converts AreaReport's samples card into a time-series chart with shaded load window)
        var coolingRes = store.Get(ModuleSlugs.Cooling);
        if (coolingRes.Status != DiagnosticStatus.NotRun)
            liveTouchedItemIds.Add("cooling");
        if (IsCompletedResult(coolingRes) && coolingRes.Report() is AreaReport coolingArea)
        {
            var coolingPts = Cooling.CoolingJudge.SamplesFromReport(coolingArea);
            if (coolingPts.Count >= 2 && coolingPts.Any(p => p.CpuC is not null))
            {
                var hasLoadPct = coolingPts.Any(p => p.LoadPercent is not null);
                var loadPts = coolingPts.Where(p => string.Equals(p.Phase, Cooling.CoolingRules.Load, StringComparison.OrdinalIgnoreCase)).ToList();
                double? loadStart = loadPts.Count > 0 ? loadPts[0].At : null;
                double? loadEnd = loadPts.Count > 0 ? loadPts[^1].At : null;
                var tjMax = Cooling.CoolingRules.Default.DefaultTjMaxC;
                var coolingSeries = new StressThermalSeries(
                    PrimaryLabel: "CPU °C",
                    LimitC: tjMax,
                    LimitLabel: $"Tj max ({tjMax:0} °C)",
                    SecondaryLabel: hasLoadPct ? "CPU load %" : null,
                    PlannedDurationSeconds: Math.Max(1, coolingPts[^1].At),
                    Samples: coolingPts.Select(p => new StressThermalSample(p.At, p.CpuC, p.LoadPercent, p.FanRpm)).ToList(),
                    PrimaryUnit: "°C");
                var coolingTitle = itemsById.TryGetValue("cooling", out var coolItem) ? coolItem.Label : TestNames.ForCertItem("cooling");
                charts.Add(new QaStressChart(
                    "cooling",
                    "cooling",
                    coolingTitle,
                    coolingRes.Status,
                    ItemSummary("cooling", coolingRes.Message),
                    DownsampleSeries(coolingSeries),
                    SecondaryUnit: hasLoadPct ? "%" : null,
                    LoadStartSeconds: loadStart,
                    LoadEndSeconds: loadEnd));
            }
        }

        // Preserve charts from saved QA draft for tests that were completed earlier (e.g. before a reboot) and not re-run in this session.
        if (draft?.StressCharts is { Count: > 0 } savedCharts)
        {
            var presentIds = new HashSet<string>(charts.Select(c => c.Id), StringComparer.OrdinalIgnoreCase);
            foreach (var saved in savedCharts)
            {
                if (presentIds.Contains(saved.Id) || liveTouchedItemIds.Contains(saved.ItemId))
                    continue;
                if (itemsById.TryGetValue(saved.ItemId, out var ownerItem) && HardwareQaSnapshot.IsTested(ownerItem) && HasChartableSamples(saved.Series))
                {
                    presentIds.Add(saved.Id);
                    charts.Add(saved);
                }
            }
        }

        return charts;
    }

    internal static StressThermalSeries DownsampleSeries(StressThermalSeries series, int maxPoints = MaxCertificateChartPoints)
    {
        var pts = series.Samples;
        if (pts is null || pts.Count == 0)
            return series;

        static double? Round1(double? v) => v is { } x && double.IsFinite(x) ? Math.Round(x, 1) : null;
        static StressThermalSample Clean(StressThermalSample p) =>
            new(Math.Round(p.ElapsedSeconds, 1), Round1(p.PrimaryTempC), Round1(p.SecondaryTempC), p.FanRpm is { } f && double.IsFinite(f) ? Math.Round(f, 0) : null);

        if (pts.Count <= maxPoints)
            return series with { Samples = pts.Select(Clean).ToList() };

        var mustKeep = new HashSet<int> { 0, pts.Count - 1 };
        int BestIndex(Func<StressThermalSample, double?> pick)
        {
            var bestIdx = -1;
            var bestVal = double.NegativeInfinity;
            for (var i = 0; i < pts.Count; i++)
            {
                if (pick(pts[i]) is { } v && v > bestVal)
                {
                    bestVal = v;
                    bestIdx = i;
                }
            }
            return bestIdx;
        }
        if (BestIndex(p => p.PrimaryTempC) is >= 0 and var pMax) mustKeep.Add(pMax);
        if (BestIndex(p => p.SecondaryTempC) is >= 0 and var sMax) mustKeep.Add(sMax);
        if (BestIndex(p => p.FanRpm) is >= 0 and var fMax) mustKeep.Add(fMax);

        var step = (double)(pts.Count - 1) / (maxPoints - 1);
        for (var k = 0; k < maxPoints; k++)
            mustKeep.Add((int)Math.Round(k * step));

        var sampled = mustKeep.OrderBy(i => i).Select(i => Clean(pts[i])).ToList();
        return series with { Samples = sampled };
    }

    private static bool IsComparison(QaBenchmarkSummary bench) => string.Equals(bench.Mode, "comparison", StringComparison.OrdinalIgnoreCase);

    /// <summary>"Overall about 9% faster", or how many things were measured when the PC was measured once.</summary>
    private static string SpeedText(QaBenchmarkSummary bench) => IsComparison(bench)
        ? BenchmarkComparison.TextFor(bench.OverallPercent)
        : Localization.CoreText.L("Cert.SpeedMeasured", bench.Metrics.Count);

    private static string SpeedClass(QaBenchmarkSummary bench) =>
        !IsComparison(bench) ? "perf-same" : bench.OverallPercent switch { >= 2 => "perf-better", <= -2 => "perf-worse", _ => "perf-same" };

    /// <summary>Starts a page after the first: shop, title, PC, certificate number and which page it is.</summary>
    private static void AppendPageHead(StringBuilder sb, HardwareQaSnapshot s, ShopBranding? b, string testId, string title, string? sub, int page, int pages)
    {
        var fullTitle = b?.ShopName is { Length: > 0 } sn ? $"{sn} — {title}" : title;
        var pc = $"{(s.ManufacturerModel != "Not reported" ? s.ManufacturerModel : s.MachineName)} · S/N {s.SerialNumber} · {s.Processor}";
        sb.Append("<div class=\"cert-shell cert-page-2\" data-testid=\"").Append(testId).Append("\">")
          .Append("<div class=\"top-row\"><div class=\"brand-block\">");
        if (b?.SafeLogoDataUri is { } logo)
            sb.Append("<img class=\"shop-logo\" src=\"").Append(E(logo)).Append("\" alt=\"").Append(E(b.ShopName ?? Localization.CoreText.L("Report.ShopLogoAlt"))).Append("\">");
        sb.Append("<div><h1>").Append(E(fullTitle)).Append("</h1><div class=\"sub\">").Append(E(pc)).Append("</div>");
        if (sub is not null) sb.Append("<div class=\"sub\">").Append(E(sub)).Append("</div>");
        sb.Append("</div></div><div class=\"page-badge\"><strong>").Append(E(s.CertificateId)).Append("</strong><div>")
          .Append(E(Localization.CoreText.L("Cert.PageOf", page, pages))).Append("</div>")
          .Append("<div class=\"hash\">SHA-256: ").Append(E(s.VerificationHash[..12].ToUpperInvariant())).Append("</div></div></div>");
        if (s.Simulated)
            sb.Append(SimulatedStamp.Html($"qa-simulated-stamp-p{page}"));
    }

    private static void AppendPageFoot(StringBuilder sb, HardwareQaSnapshot s, string generatedBy) =>
        sb.Append("<div class=\"footer\"><div>")
          .Append("<div>").Append(E(Localization.CoreText.L("Cert.GeneratedLocallyBy", s.OperatingSystem, generatedBy))).Append("</div></div>")
          .Append("<div class=\"hash\">").Append(E(Localization.CoreText.L("Cert.DigestLabel", s.VerificationHash[..24]))).Append("</div></div>")
          .Append("</div>");

    /// <summary>Page 2: every speed measurement, before and after the service (or once), and what the service changed.</summary>
    private static void RenderSpeedPageHtml(StringBuilder sb, HardwareQaSnapshot s, ShopBranding? b, string generatedBy, QaBenchmarkSummary bench, int pages)
    {
        var both = IsComparison(bench);
        AppendPageHead(sb, s, b, "qa-speed-page", Localization.CoreText.L(both ? "Cert.SpeedTitle" : "Cert.Speed"), null, 2, pages);
        if (both)
            sb.Append("<p class=\"speed-lead ").Append(SpeedClass(bench)).Append("\">").Append(E(SpeedText(bench))).Append("</p>");
        sb.Append("<table class=\"speed-table").Append(both ? "" : " speed-once").Append("\" data-testid=\"qa-speed-table\"><thead><tr><th>")
          .Append(E(Localization.CoreText.L("Report.ColMeasured"))).Append("</th>");
        foreach (var column in both ? new[] { "Report.ColBefore", "Report.ColAfter", "Report.ColResult" } : ["Cert.ColMeasuredResult"])
            sb.Append("<th>").Append(E(Localization.CoreText.L(column))).Append("</th>");
        sb.Append("</tr></thead><tbody>");
        foreach (var m in bench.Metrics)
        {
            sb.Append("<tr data-perf-kind=\"").Append(E(m.Kind)).Append("\"><td><strong>").Append(E(m.Label)).Append("</strong>");
            if (m.Meaning is { Length: > 0 } meaning) sb.Append("<div class=\"sub\">").Append(E(meaning)).Append("</div>");
            sb.Append("</td>");
            if (both)
                sb.Append("<td>").Append(E(m.Before ?? "—")).Append("</td><td>").Append(E(m.After ?? "—")).Append("</td><td class=\"")
                  .Append(m.Verdict switch { "better" => "perf-better", "worse" => "perf-worse", _ => "perf-same" }).Append("\">").Append(E(m.Change)).Append("</td>");
            else
                sb.Append("<td>").Append(E(m.After ?? m.Before ?? "—")).Append("</td>");
            sb.Append("</tr>");
        }
        sb.Append("</tbody></table>");
        if (both && s.Changes is { Count: > 0 } changes)
        {
            sb.Append("<div class=\"speed-changes\" data-testid=\"qa-speed-changes\"><h2>").Append(E(Localization.CoreText.L("Cert.WhatChanged"))).Append("</h2><ul>");
            foreach (var c in changes) sb.Append("<li>").Append(E(c)).Append("</li>");
            sb.Append("</ul></div>");
        }
        if (both && bench.CleanBoot)
            sb.Append("<p class=\"sub speed-note\">").Append(E(Localization.CoreText.L("Cert.SpeedSameWay"))).Append("</p>");
        AppendPageFoot(sb, s, generatedBy);
    }

    private static void RenderStressAppendixHtml(
        StringBuilder sb,
        HardwareQaSnapshot s,
        ShopBranding? b,
        string generatedBy,
        IReadOnlyList<QaStressChart> charts,
        int pages)
    {
        AppendPageHead(sb, s, b, "qa-stress-appendix", "Detailed Stress & Thermal Telemetry",
            Localization.CoreText.L("Cert.StressAppendixDetail"), pages, pages);

        sb.Append("<div class=\"stress-grid\">");
        for (var i = 0; i < charts.Count; i++)
        {
            var isWide = charts.Count == 1 || (charts.Count % 2 == 1 && i == charts.Count - 1);
            RenderStressChartCard(sb, charts[i], isWide);
        }
        sb.Append("</div>");

        AppendPageFoot(sb, s, generatedBy);
    }

    private static void RenderStressChartCard(StringBuilder sb, QaStressChart chart, bool wide)
    {
        var s = chart.Series;
        var pts = s.Samples ?? [];
        if (pts.Count == 0) return;

        var (pillCls, pillText) = PillFor(chart.Status);
        var lastAt = Math.Max(1.0, pts[^1].ElapsedSeconds);
        var durationSpan = TimeSpan.FromSeconds(Math.Max(lastAt, s.PlannedDurationSeconds > 0 && lastAt >= s.PlannedDurationSeconds * 0.85 ? s.PlannedDurationSeconds : lastAt));
        var durationLabel = LiveProgress.Clock(TimeSpan.FromSeconds(Math.Round(lastAt)));

        var unit = string.IsNullOrWhiteSpace(s.PrimaryUnit) ? "°C" : s.PrimaryUnit;
        var isCelsius = string.Equals(unit, "°C", StringComparison.Ordinal);
        var unitSuffix = isCelsius ? "°C" : $" {unit}";
        var secIsPercent = string.Equals(chart.SecondaryUnit, "%", StringComparison.Ordinal);

        var primValues = pts.Select(p => p.PrimaryTempC).OfType<double>().ToList();
        var secValues = !string.IsNullOrWhiteSpace(s.SecondaryLabel) ? pts.Select(p => p.SecondaryTempC).OfType<double>().ToList() : [];
        var fanValues = pts.Where(p => p.FanRpm is > 0).Select(p => p.FanRpm!.Value).ToList();

        var hasPrimary = primValues.Count > 0;
        var hasSecondary = secValues.Count > 0;
        var hasFan = fanValues.Count > 0;

        var maxForPrimaryScale = secIsPercent
            ? primValues.DefaultIfEmpty(isCelsius ? 60 : 10).Max()
            : primValues.Concat(secValues).DefaultIfEmpty(isCelsius ? 60 : 10).Max();
        var top = isCelsius
            ? Math.Max(s.LimitC is { } l ? l + 5 : 100, Math.Ceiling((maxForPrimaryScale + 5) / 10.0) * 10)
            : StressThermalSeries.NiceCeiling(Math.Max(s.LimitC ?? 0, maxForPrimaryScale) * 1.2);
        var secTop = secIsPercent ? 100.0 : top;
        var fanTop = hasFan ? Math.Max(1000, fanValues.Max()) : 1000;

        double W = wide ? 760 : 380;
        // The left margin holds the axis label and the top margin the limit label, so neither is drawn over a line.
        const double H = 136, PadL = 34, PadR = 12, PadT = 18, PadB = 20;
        var plotW = W - PadL - PadR;
        var plotH = H - PadT - PadB;
        const string Halo = "\" stroke=\"#fff\" stroke-width=\"3\" stroke-linejoin=\"round\" paint-order=\"stroke";

        double X(double sec) => PadL + plotW * Math.Clamp(sec / lastAt, 0, 1);
        double Y(double v, double max) => PadT + plotH * (1.0 - Math.Clamp(v / Math.Max(1, max), 0, 1));
        static string F(double v) => v.ToString("0.#", CultureInfo.InvariantCulture);

        string Polyline(Func<StressThermalSample, double?> pick, double max) => string.Join(" ",
            pts.Where(p => pick(p).HasValue)
               .Select(p => $"{F(X(p.ElapsedSeconds))},{F(Y(pick(p)!.Value, max))}"));

        sb.Append("<div class=\"stress-card").Append(wide ? " stress-card-wide" : "").Append("\" data-testid=\"qa-stress-chart-").Append(E(chart.Id)).Append("\">")
          .Append("<div class=\"stress-head\"><div class=\"stress-title\">").Append(E(chart.Title)).Append("</div>")
          .Append("<div class=\"stress-badges\"><span class=\"stress-dur\">").Append(E(durationLabel)).Append("</span>")
          .Append("<span class=\"pill ").Append(pillCls).Append("\">").Append(E(pillText)).Append("</span></div></div>")
          .Append("<div class=\"stress-sum\">").Append(E(chart.Summary)).Append("</div>");

        // Inline vector SVG (explicit light-mode hex palette for standalone HTML, print, PDF, and portal views)
        sb.Append("<svg class=\"stress-svg\" viewBox=\"0 0 ").Append(F(W)).Append(' ').Append(F(H))
          .Append("\" role=\"img\" aria-label=\"").Append(E($"{chart.Title} telemetry chart")).Append("\">");

        // Optional shaded load window (Cooling full-load phase)
        if (chart.LoadStartSeconds is { } ls && chart.LoadEndSeconds is { } le && le > ls)
        {
            var lx = X(ls);
            var lw = Math.Max(2, X(le) - lx);
            sb.Append("<rect x=\"").Append(F(lx)).Append("\" y=\"").Append(F(PadT)).Append("\" width=\"").Append(F(lw)).Append("\" height=\"").Append(F(plotH))
              .Append("\" fill=\"#dc2626\" fill-opacity=\"0.07\"/>")
              // At the bottom: under full load the curves and the limit line are all near the top.
              .Append("<text x=\"").Append(F(lx + 4)).Append("\" y=\"").Append(F(PadT + plotH - 4))
              .Append("\" font-size=\"8.5\" fill=\"#b91c1c\">Full load</text>");
        }

        // Horizontal gridlines (top, 50%, baseline)
        var topY = Y(top, top);
        var midY = Y(top / 2.0, top);
        var botY = Y(0, top);
        var valFmt = top < 20 ? "0.#" : "0";
        sb.Append("<line x1=\"").Append(F(PadL)).Append("\" y1=\"").Append(F(topY)).Append("\" x2=\"").Append(F(W - PadR)).Append("\" y2=\"").Append(F(topY)).Append("\" stroke=\"#f1f5f9\" stroke-width=\"1\"/>")
          .Append("<line x1=\"").Append(F(PadL)).Append("\" y1=\"").Append(F(midY)).Append("\" x2=\"").Append(F(W - PadR)).Append("\" y2=\"").Append(F(midY)).Append("\" stroke=\"#e2e8f0\" stroke-width=\"1\"/>")
          .Append("<line x1=\"").Append(F(PadL)).Append("\" y1=\"").Append(F(botY)).Append("\" x2=\"").Append(F(W - PadR)).Append("\" y2=\"").Append(F(botY)).Append("\" stroke=\"#cbd5e1\" stroke-width=\"1\"/>")
          .Append("<text class=\"stress-axis\" x=\"").Append(F(PadL - 4)).Append("\" y=\"").Append(F(midY + 3)).Append("\" text-anchor=\"end\" font-size=\"8.5\" fill=\"#64748b\">")
          // A longer unit doesn't fit beside the axis; the legend under the chart has it.
          .Append(E((top / 2.0).ToString(valFmt, CultureInfo.InvariantCulture) + (isCelsius ? "°C" : ""))).Append("</text>");

        // Limit / Tj max line; its label is drawn after the curves
        var limY = s.LimitC is { } lim && lim > 0 && lim <= top ? Y(lim, top) : (double?)null;
        if (limY is { } limLineY)
        {
            sb.Append("<line class=\"stress-limit\" x1=\"").Append(F(PadL)).Append("\" y1=\"").Append(F(limLineY)).Append("\" x2=\"").Append(F(W - PadR)).Append("\" y2=\"").Append(F(limLineY))
              .Append("\" stroke=\"#dc2626\" stroke-width=\"1\" stroke-dasharray=\"4 3\" opacity=\"0.7\"/>");
        }

        // Curves: Fan RPM (dashed slate), Secondary (sky blue), Primary (crimson)
        if (hasFan && pts.Count(p => p.FanRpm is not null) >= 2)
        {
            sb.Append("<polyline points=\"").Append(Polyline(p => p.FanRpm, fanTop))
              .Append("\" fill=\"none\" stroke=\"#64748b\" stroke-width=\"1.1\" stroke-dasharray=\"3 2\"/>");
        }
        if (hasSecondary && pts.Count(p => p.SecondaryTempC is not null) >= 2)
        {
            sb.Append("<polyline points=\"").Append(Polyline(p => p.SecondaryTempC, secTop))
              .Append("\" fill=\"none\" stroke=\"#0284c7\" stroke-width=\"1.5\"/>");
        }
        if (hasPrimary && pts.Count(p => p.PrimaryTempC is not null) >= 2)
        {
            sb.Append("<polyline points=\"").Append(Polyline(p => p.PrimaryTempC, top))
              .Append("\" fill=\"none\" stroke=\"#dc2626\" stroke-width=\"1.9\"/>");
        }

        if (limY is { } limLabelY)
        {
            // Above its line; when the line is near the top, above the whole plot (a load curve can run along the top edge).
            var labelY = limLabelY - PadT < 14 ? PadT - 4 : limLabelY - 4;
            var limLabel = s.LimitLabel ?? $"Limit ({s.LimitC!.Value.ToString("0", CultureInfo.InvariantCulture)} {unit})";
            sb.Append("<text class=\"stress-limit-label\" x=\"").Append(F(PadL)).Append("\" y=\"").Append(F(labelY)).Append(Halo)
              .Append("\" font-size=\"8.5\" fill=\"#dc2626\">").Append(E(limLabel)).Append("</text>");
        }

        // X-axis time ticks (0:00, midpoint, end)
        var midClock = LiveProgress.Clock(TimeSpan.FromSeconds(Math.Round(lastAt / 2.0)));
        sb.Append("<text x=\"").Append(F(PadL)).Append("\" y=\"").Append(F(H - 5)).Append("\" font-size=\"8.5\" fill=\"#64748b\">0:00</text>")
          .Append("<text x=\"").Append(F(PadL + plotW / 2.0)).Append("\" y=\"").Append(F(H - 5)).Append("\" text-anchor=\"middle\" font-size=\"8.5\" fill=\"#64748b\">").Append(E(midClock)).Append("</text>")
          .Append("<text x=\"").Append(F(W - PadR)).Append("\" y=\"").Append(F(H - 5)).Append("\" text-anchor=\"end\" font-size=\"8.5\" fill=\"#64748b\">").Append(E(durationLabel)).Append("</text>")
          .Append("</svg>");

        // Legend with concrete start -> peak -> end numbers
        sb.Append("<div class=\"stress-legend\">");
        if (hasPrimary)
        {
            var pFmt = isCelsius ? "0" : "0.0";
            var pStart = primValues[0].ToString(pFmt, CultureInfo.InvariantCulture);
            var pPeak = primValues.Max().ToString(pFmt, CultureInfo.InvariantCulture);
            var pEnd = primValues[^1].ToString(pFmt, CultureInfo.InvariantCulture);
            var pName = StressThermalSeries.StripUnit(s.PrimaryLabel, unit);
            sb.Append("<span><strong style=\"color:#dc2626\">■</strong> ").Append(E(pName))
              .Append(": start ").Append(E(pStart)).Append(E(unitSuffix))
              .Append(" · peak <strong>").Append(E(pPeak)).Append(E(unitSuffix)).Append("</strong>")
              .Append(" · end ").Append(E(pEnd)).Append(E(unitSuffix)).Append("</span>");
        }
        if (hasSecondary && !string.IsNullOrWhiteSpace(s.SecondaryLabel))
        {
            var sSuffix = secIsPercent ? "%" : unitSuffix;
            var sPeak = secValues.Max().ToString("0", CultureInfo.InvariantCulture);
            var sName = secIsPercent ? StressThermalSeries.StripUnit(s.SecondaryLabel, "%") : StressThermalSeries.StripUnit(s.SecondaryLabel, unit);
            sb.Append("<span><strong style=\"color:#0284c7\">■</strong> ").Append(E(sName))
              .Append(": peak ").Append(E(sPeak)).Append(E(sSuffix)).Append("</span>");
        }
        if (hasFan)
        {
            var fMin = fanValues.Min();
            var fMax = fanValues.Max();
            var fanRange = Math.Abs(fMax - fMin) < 25
                ? $"{fMax.ToString("N0", CultureInfo.InvariantCulture)} RPM"
                : $"{fMin.ToString("N0", CultureInfo.InvariantCulture)}–{fMax.ToString("N0", CultureInfo.InvariantCulture)} RPM";
            sb.Append("<span><strong style=\"color:#64748b\">┅</strong> Fan: ").Append(E(fanRange)).Append("</span>");
        }
        _ = durationSpan;
        sb.Append("</div></div>");
    }

    internal static List<string> BuildContactParts(ShopBranding? b)
    {
        var parts = new List<string>(4);
        if (b is null) return parts;
        if (!string.IsNullOrWhiteSpace(b.Phone)) parts.Add(E(b.Phone));
        if (!string.IsNullOrWhiteSpace(b.Email)) parts.Add(E(b.Email));
        if (b.SafeWebsiteHref is { } href && !string.IsNullOrWhiteSpace(b.Website))
            parts.Add($"<a href=\"{E(href)}\" style=\"color:inherit\">{E(b.Website.Trim())}</a>");
        if (!string.IsNullOrWhiteSpace(b.Address)) parts.Add(E(b.Address));
        return parts;
    }

    private static HardwareQaVerdict ComputeVerdict(IReadOnlyList<HardwareQaItem> items)
    {
        var tested = items.Where(i => !i.Cancelled && i.Status is DiagnosticStatus.Ok or DiagnosticStatus.Warning or DiagnosticStatus.Error).ToList();
        if (tested.Any(i => i.Status == DiagnosticStatus.Error)) return HardwareQaVerdict.AttentionRequired;
        if (tested.Any(i => i.Status == DiagnosticStatus.Warning)) return HardwareQaVerdict.PassedWithNotes;
        return tested.Count >= 4 ? HardwareQaVerdict.CertifiedPass : HardwareQaVerdict.IntakeSnapshot;
    }

    private static string ComputeVerificationHash(
        DateTimeOffset when, string machine, string model, string serial, HardwareQaVerdict verdict,
        IReadOnlyList<HardwareQaItem> items, QaBenchmarkSummary? benchmark = null)
    {
        var canonical = new StringBuilder(512);
        canonical.Append("RPD-QA-V1|")
                 .Append(when.UtcDateTime.ToString("O")).Append('|')
                 .Append(machine).Append('|')
                 .Append(model).Append('|')
                 .Append(serial).Append('|')
                 .Append(verdict);
        foreach (var item in items)
            canonical.Append('|').Append(item.Id).Append(':').Append(item.Cancelled ? "Cancelled" : item.Status.ToString()).Append(':').Append(item.Summary);
        if (benchmark is { Metrics.Count: > 0 })
        {
            canonical.Append("|BENCH:").Append(benchmark.Mode).Append(':').Append(benchmark.Headline ?? "");
            foreach (var m in benchmark.Metrics)
                canonical.Append('|').Append(m.Kind).Append('=').Append(m.Before ?? "").Append('>').Append(m.After ?? "").Append(':').Append(m.Change ?? "");
        }

        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString()));
        return Convert.ToHexStringLower(bytes);
    }

    private static string BuildQrPayload(
        string certId, string shortHash, string model, string machine, string serial,
        HardwareQaVerdict verdict, DateTimeOffset when, ShopBranding? branding, bool simulated = false)
    {
        if (branding?.SafeVerificationBaseUrl is { } baseUrl)
        {
            var url = $"{baseUrl}/{Uri.EscapeDataString(certId)}?h={shortHash}{(simulated ? "&sim=1" : "")}";
            if (Encoding.UTF8.GetByteCount(url) <= QrCodeSvg.MaxUtf8Bytes)
                return url;
        }

        var vCode = verdict switch
        {
            HardwareQaVerdict.CertifiedPass => "PASS",
            HardwareQaVerdict.PassedWithNotes => "WARN",
            HardwareQaVerdict.AttentionRequired => "FAIL",
            _ => "INTAKE",
        };
        var hwLabel = TruncateAsciiSafe(model != "Not reported" ? model : machine, 42);
        var snLabel = TruncateAsciiSafe(serial, 32);
        var tag = simulated ? "RPD-QA-SIM" : "RPD-QA";
        var payload = $"{tag}|{certId}|{hwLabel}|SN:{snLabel}|{vCode}|{when.UtcDateTime:yyyy-MM-dd}|{shortHash}";
        if (Encoding.UTF8.GetByteCount(payload) <= QrCodeSvg.MaxUtf8Bytes)
            return payload;

        return $"{tag}|{certId}|{vCode}|{shortHash}";
    }

    private static string TruncateAsciiSafe(string value, int maxChars)
    {
        var clean = value.Replace('|', '/').Trim();
        return clean.Length <= maxChars ? clean : clean[..maxChars].TrimEnd();
    }

    private static bool IsPlaceholderSerial(string s)
    {
        var t = s.Trim();
        return t.Length == 0
            || t.Equals("To be filled by O.E.M.", StringComparison.OrdinalIgnoreCase)
            || t.Equals("Default string", StringComparison.OrdinalIgnoreCase)
            || t.Equals("System Serial Number", StringComparison.OrdinalIgnoreCase)
            || t.Equals("None", StringComparison.OrdinalIgnoreCase)
            || t.Equals("0", StringComparison.OrdinalIgnoreCase);
    }

    private static string FormatMemorySpec(HardwareInventory? inv)
    {
        if (inv is null || inv.TotalMemoryBytes is not > 0) return "Not reported";
        var total = HardwareInventory.FormatBytes(inv.TotalMemoryBytes);
        var sticks = inv.Memory.Items.Where(m => m.IsPopulated).ToList();
        if (sticks.Count == 0) return total;
        var speed = sticks.Select(s => s.ConfiguredClockSpeedMts ?? s.MaxSpeedMts).FirstOrDefault(v => v is > 0);
        var memType = sticks.Select(s => s.MemoryType).FirstOrDefault(t => !string.IsNullOrWhiteSpace(t) && !t.Equals("Unknown", StringComparison.OrdinalIgnoreCase));
        var extra = new List<string> { $"{sticks.Count} DIMM{(sticks.Count == 1 ? "" : "s")}" };
        if (!string.IsNullOrWhiteSpace(memType)) extra.Add(memType);
        if (speed is > 0) extra.Add($"{speed} MT/s");
        return $"{total} ({string.Join(", ", extra)})";
    }

    private static string FormatStorageSpec(HardwareInventory? inv)
    {
        if (inv is null || inv.Disks.Items.Count == 0) return "Not reported";
        var parts = inv.Disks.Items.Take(2).Select(d =>
        {
            var name = !string.IsNullOrWhiteSpace(d.HardwareModel) ? d.HardwareModel
                : !string.IsNullOrWhiteSpace(d.Name) ? d.Name : "Drive";
            return d.SizeBytes is > 0 ? $"{name} ({HardwareInventory.FormatBytes(d.SizeBytes)})" : name;
        }).ToList();
        if (inv.Disks.Items.Count > 2) parts.Add($"+{inv.Disks.Items.Count - 2} more");
        return string.Join("; ", parts);
    }

    private static HardwareQaItem BuildSimpleItem(string id, string label, DiagnosticResult r, string? okOverride = null)
    {
        if (CheckEnableRules.IsTurnedOff(r))
            return new HardwareQaItem(id, label, DiagnosticStatus.NotRun, r.Message);
        var summary = r.Status == DiagnosticStatus.NotRun ? Localization.CoreText.L("Cert.NotRun")
            : r.Status == DiagnosticStatus.Ok && !string.IsNullOrWhiteSpace(okOverride) ? okOverride
            : string.IsNullOrWhiteSpace(r.Message) ? r.Status.ToString() : r.Message;
        return new HardwareQaItem(id, label, r.Status, summary, r.Cancelled);
    }

    private static HardwareQaItem BuildAreaItem(string id, string label, DiagnosticResult r)
    {
        if (CheckEnableRules.IsTurnedOff(r))
            return new HardwareQaItem(id, label, DiagnosticStatus.NotRun, r.Message);
        if (r.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem(id, label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRun"));
        var summary = r.Report() is AreaReport ar
            ? SummarizeAreaResult(ar, r.Status, r.Message)
            : r.Message;
        return new HardwareQaItem(id, label, r.Status, summary, r.Cancelled);
    }

    private static string SummarizeAreaResult(AreaReport ar, DiagnosticStatus status, string fallback)
    {
        var baseSummary = !string.IsNullOrWhiteSpace(ar.Summary) ? ar.Summary : fallback;
        if (status is not (DiagnosticStatus.Error or DiagnosticStatus.Warning))
            return baseSummary;

        var details = new List<string>();
        foreach (var card in ar.Cards.Where(c => c.Level is AreaLevel.Error or AreaLevel.Warning))
        {
            var problemRows = card.Rows.Where(row => row.Level is AreaLevel.Error or AreaLevel.Warning).ToList();
            if (problemRows.Count > 0)
            {
                foreach (var row in problemRows)
                {
                    var text = FormatProblemRow(card.Id, row);
                    if (!string.IsNullOrWhiteSpace(text) && !details.Contains(text, StringComparer.OrdinalIgnoreCase))
                        details.Add(text);
                }
            }
            else if (!string.IsNullOrWhiteSpace(card.Headline)
                && !baseSummary.Contains(card.Headline, StringComparison.OrdinalIgnoreCase))
            {
                details.Add(card.Headline.Trim());
            }
        }
        if (details.Count == 0)
            return baseSummary;

        var shown = details.Take(3).ToList();
        var suffix = string.Join("; ", shown) + (details.Count > 3 ? $" (+{details.Count - 3} more)" : "");
        return string.IsNullOrWhiteSpace(baseSummary) ? suffix : $"{baseSummary} — {suffix}";
    }

    private static string FormatProblemRow(string cardId, AreaRow row)
    {
        var vals = row.Values.Select(v => (v ?? "").Trim()).Where(v => v.Length > 0).ToList();
        if (vals.Count == 0) return "";
        if (string.Equals(cardId, "problems", StringComparison.OrdinalIgnoreCase) && vals.Count >= 3)
            return $"{vals[0]} ({vals[2]})";
        if (vals.Count >= 2 && !string.Equals(vals[0], vals[^1], StringComparison.OrdinalIgnoreCase))
            return $"{vals[0]}: {vals[^1]}";
        return vals[0];
    }

    private static HardwareQaItem BuildSecurityItem(DiagnosticResult r)
    {
        var label = TestNames.ForCertItem("security");
        if (CheckEnableRules.IsTurnedOff(r))
            return new HardwareQaItem("security", label, DiagnosticStatus.NotRun, r.Message);
        if (r.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("security", label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRun"));
        var sec = (r.Report() as Security.SecurityAuditReport)?.Whole;
        var listedElsewhere = r.Report() is Security.SecurityAuditReport { ListedInEssentials.Count: > 0 };
        var baseSummary = listedElsewhere ? sec!.Summary : string.IsNullOrWhiteSpace(r.Message) ? r.Status.ToString() : r.Message;
        if (sec is { NeedsAttention.Count: > 0 })
        {
            var names = sec.NeedsAttention.Take(3).Select(f => f.Name).Where(n => !string.IsNullOrWhiteSpace(n)).ToList();
            if (names.Count > 0)
            {
                var suffix = string.Join("; ", names) + (sec.NeedsAttention.Count > 3 ? $" (+{sec.NeedsAttention.Count - 3} more)" : "");
                baseSummary = $"{baseSummary} — {suffix}";
            }
        }
        return new HardwareQaItem("security", label, listedElsewhere ? sec!.Status : r.Status, baseSummary, r.Cancelled);
    }

    private static HardwareQaItem BuildSensorsItem(DiagnosticResult r)
    {
        var label = TestNames.ForCertItem("sensors");
        if (CheckEnableRules.IsTurnedOff(r))
            return new HardwareQaItem("sensors", label, DiagnosticStatus.NotRun, r.Message);
        if (r.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("sensors", label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRun"));
        if (r.Report() is SensorReport sr)
        {
            var cpu = sr.Groups.FirstOrDefault(g => g.Id == "cpu")?.Hottest;
            var gpu = sr.Groups.FirstOrDefault(g => g.Id == "gpu")?.Hottest;
            var temps = new List<string>();
            if (cpu is { } c) temps.Add($"CPU {c:0.#} °C");
            if (gpu is { } g) temps.Add($"GPU {g:0.#} °C");
            if (temps.Count > 0)
                return new HardwareQaItem("sensors", label, r.Status, $"{string.Join(" · ", temps)} ({r.Message})", r.Cancelled);
        }
        return new HardwareQaItem("sensors", label, r.Status, r.Message, r.Cancelled);
    }

    private static HardwareQaItem BuildDiskSpeedItem(DiagnosticResult r)
    {
        var label = TestNames.ForCertItem("disk-speed");
        if (r.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("disk-speed", label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRun"));
        if (r.Report() is DiskSpeedReport dr && dr.SequentialReadMBps is { } sr && dr.SequentialWriteMBps is { } sw)
            return new HardwareQaItem("disk-speed", label, r.Status,
                Localization.CoreText.L("Core.Workflow.CertDiskSpeedSummary", sr.ToString("0"), sw.ToString("0"), dr.DataErrors), r.Cancelled);
        return new HardwareQaItem("disk-speed", label, r.Status, r.Message, r.Cancelled);
    }

    private static HardwareQaItem BuildAudioItem(DiagnosticResult spkToMic, DiagnosticResult micToSpk)
    {
        var label = TestNames.ForCertItem("audio");
        if (spkToMic.Status == DiagnosticStatus.NotRun && micToSpk.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("audio", label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRunAudio"));

        if (spkToMic.Status != DiagnosticStatus.NotRun && micToSpk.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("audio", label, spkToMic.Status, spkToMic.Message, spkToMic.Cancelled);
        if (micToSpk.Status != DiagnosticStatus.NotRun && spkToMic.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("audio", label, micToSpk.Status, micToSpk.Message, micToSpk.Cancelled);

        var worst = CombineStatus(spkToMic.Status, micToSpk.Status);
        var cancelled = spkToMic.Cancelled && micToSpk.Cancelled;
        return new HardwareQaItem("audio", label, worst,
            $"Speaker→Mic: {spkToMic.Message} · Mic→Speaker: {micToSpk.Message}", cancelled);
    }

    private static HardwareQaItem BuildIntegrityItem(DiagnosticResult combined)
    {
        var label = TestNames.ForCertItem("integrity");
        if (combined.Payload is not WindowsIntegrityResults { } parts)
            return new HardwareQaItem("integrity", label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRun"));
        var dism = parts.Dism;
        var sfc = parts.Sfc ?? DiagnosticResult.NotRun(ModuleSlugs.WindowsIntegrity);
        if (dism.Status == DiagnosticStatus.NotRun && sfc.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("integrity", label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRun"));
        var dismText = CleanIntegrityMessage(dism.Message, isSfc: false);
        var sfcText = CleanIntegrityMessage(sfc.Message, isSfc: true);
        if (dism.Status != DiagnosticStatus.NotRun && sfc.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("integrity", label, dism.Status, $"Windows image: {dismText}", dism.Cancelled);
        if (sfc.Status != DiagnosticStatus.NotRun && dism.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("integrity", label, sfc.Status, $"System files: {sfcText}", sfc.Cancelled);

        var worst = CombineStatus(dism.Status, sfc.Status);
        return new HardwareQaItem("integrity", label, worst,
            $"Windows image: {dismText} · System files: {sfcText}", dism.Cancelled && sfc.Cancelled);
    }

    private static string CleanIntegrityMessage(string? message, bool isSfc)
    {
        var text = (message ?? "").Trim();
        if (text.Length == 0) return "";
        if (isSfc)
        {
            if (text.StartsWith("SFC found ", StringComparison.OrdinalIgnoreCase))
                text = "Found " + text["SFC found ".Length..];
            else if (text.StartsWith("SFC ", StringComparison.OrdinalIgnoreCase))
                text = char.ToUpperInvariant(text[4]) + text[5..];
            else if (text.StartsWith("SFC: ", StringComparison.OrdinalIgnoreCase))
                text = text["SFC: ".Length..];
        }
        else
        {
            if (text.StartsWith("DISM: ", StringComparison.OrdinalIgnoreCase))
                text = text["DISM: ".Length..];
            else if (text.StartsWith("DISM ", StringComparison.OrdinalIgnoreCase))
                text = char.ToUpperInvariant(text[5]) + text[6..];
        }
        return text;
    }

    private static HardwareQaItem BuildStabilityItem(ResultStore store)
    {
        const string id = "stability";
        var label = TestNames.ForCertItem("stability");

        var crashes = store.Get(ModuleSlugs.Crashes);
        if (crashes.Status != DiagnosticStatus.NotRun && crashes.Report() is AreaReport crashRep)
        {
            var sysCards = crashRep.Cards.Where(c => c.Id is "bsods" or "power" or "whea").ToList();
            if (sysCards.Count > 0)
            {
                if (sysCards.All(c => c.ErrorText is not null))
                    return new HardwareQaItem(id, label, DiagnosticStatus.Warning, Localization.CoreText.L("Cert.StabilityReadFailed"), crashes.Cancelled);

                var readable = sysCards.Where(c => c.ErrorText is null).ToList();
                var status = AreaReport.Worst(readable.Select(c => c.Level));
                if (sysCards.Any(c => c.ErrorText is not null) && status == DiagnosticStatus.Ok)
                    status = DiagnosticStatus.Warning;
                return new HardwareQaItem(id, label, status, SummarizeStabilityCards(sysCards), crashes.Cancelled);
            }
        }

        var bsod = store.Get(ModuleSlugs.BsodHistory);
        if (bsod.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem(id, label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRun"));
        if (bsod.Report() is AreaReport bsodRep)
        {
            var sysCards = bsodRep.Cards.Where(c => c.Id is "bsods" or "power" or "whea").ToList();
            if (sysCards.Count > 0)
            {
                var readable = sysCards.Where(c => c.ErrorText is null).ToList();
                var status = readable.Count > 0 ? AreaReport.Worst(readable.Select(c => c.Level)) : bsod.Status;
                return new HardwareQaItem(id, label, status, SummarizeStabilityCards(sysCards), bsod.Cancelled);
            }
            return BuildAreaItem(id, label, bsod);
        }
        return BuildSimpleItem(id, label, bsod);
    }

    private static string SummarizeStabilityCards(IReadOnlyList<AreaCard> sysCards)
    {
        var bsod = sysCards.FirstOrDefault(c => c.Id == "bsods");
        var power = sysCards.FirstOrDefault(c => c.Id == "power");
        var whea = sysCards.FirstOrDefault(c => c.Id == "whea");
        var parts = new List<string>(3);
        if (bsod is { Rows.Count: > 0 }) parts.Add(bsod.Headline);
        if (power is { Rows.Count: > 0 }) parts.Add(power.Headline);
        if (whea is { Rows.Count: > 0 }) parts.Add($"WHEA: {whea.Headline}");
        return parts.Count == 0
            ? Localization.CoreText.L("Cert.StabilityClean")
            : string.Join(" · ", parts);
    }

    /// <summary>
    /// A later QA item: like <see cref="BuildAreaItem"/>, but "Couldn't run" or not on this PC (no battery for the charger test, no
    /// sensors) is not a hardware problem, so it isn't a note on the certificate either.
    /// </summary>
    private static HardwareQaItem BuildAddedItem(string id, string label, DiagnosticResult r)
    {
        if (r.Status is not (DiagnosticStatus.NotRun or DiagnosticStatus.Running) && !CheckEnableRules.IsTurnedOff(r) && CheckRows.IsCouldNotRun(r))
            return new HardwareQaItem(id, label, DiagnosticStatus.NotRun, string.IsNullOrWhiteSpace(r.Message) ? Localization.CoreText.L("Cert.CouldNotRunOnPc") : r.Message, Ran: true);
        return BuildAreaItem(id, label, r);
    }

    /// <summary>Leaves out items that never ran (see <see cref="HardwareQaItem.Ran"/>).</summary>
    private static IEnumerable<HardwareQaItem> RanOnly(params HardwareQaItem[] items) =>
        items.Where(i => i.Ran || i.Status != DiagnosticStatus.NotRun);

    private static HardwareQaItem BuildPointerItem(PhysicalBenchQaSnapshot? qa)
    {
        const string id = "pointer";
        var label = TestNames.ForCertItem("pointer");
        var status = MapPhysicalOutcome(qa?.PointerOutcome ?? PhysicalCheckOutcome.NotRun);
        var summary = !string.IsNullOrWhiteSpace(qa?.PointerSummary) ? qa.PointerSummary.Trim()
            : status == DiagnosticStatus.NotRun ? Localization.CoreText.L("Cert.NotRunInteractive")
            : status == DiagnosticStatus.Ok ? Localization.CoreText.L("Cert.VerifiedByTech") : Localization.CoreText.L("Cert.Failed");
        return new HardwareQaItem(id, label, status, summary);
    }

    private static HardwareQaItem BuildKeyboardItem(PhysicalBenchQaSnapshot? qa)
    {
        const string id = "keyboard";
        var label = TestNames.ForCertItem("keyboard");
        var outcome = qa?.KeyboardOutcome ?? PhysicalCheckOutcome.NotRun;
        var status = MapPhysicalOutcome(outcome);
        if (status == DiagnosticStatus.NotRun)
        {
            var summary = qa is { UniqueKeysPressed: > 0 }
                ? $"In progress ({qa.UniqueKeysPressed} {(qa.UniqueKeysPressed == 1 ? "key" : "keys")} pressed · {qa.PeakKeyRollover}-key rollover) — mark Pass or Fail"
                : Localization.CoreText.L("Cert.NotRunInteractive");
            return new HardwareQaItem(id, label, DiagnosticStatus.NotRun, summary);
        }

        var parts = new List<string>(3);
        if (qa is { UniqueKeysPressed: > 0 })
            parts.Add($"{qa.UniqueKeysPressed} {(qa.UniqueKeysPressed == 1 ? "key" : "keys")} verified");
        if (qa is { PeakKeyRollover: > 0 })
            parts.Add($"{qa.PeakKeyRollover}-key rollover");
        if (!string.IsNullOrWhiteSpace(qa?.KeyboardNotes))
            parts.Add(qa.KeyboardNotes.Trim());
        if (parts.Count == 0)
            parts.Add(status == DiagnosticStatus.Ok ? Localization.CoreText.L("Cert.VerifiedByTech") : status == DiagnosticStatus.Warning ? Localization.CoreText.L("Cert.PassedWithNote") : Localization.CoreText.L("Cert.FailedInspection"));

        return new HardwareQaItem(id, label, status, string.Join(" · ", parts));
    }

    private static HardwareQaItem BuildDisplayItem(PhysicalBenchQaSnapshot? qa)
    {
        const string id = "display";
        var label = TestNames.ForCertItem("display");
        var outcome = qa?.DisplayOutcome ?? PhysicalCheckOutcome.NotRun;
        var status = MapPhysicalOutcome(outcome);
        if (status == DiagnosticStatus.NotRun)
        {
            var summary = qa is { SolidColorsInspected: > 0 }
                ? $"In progress ({qa.SolidColorsInspected} test {(qa.SolidColorsInspected == 1 ? "pattern" : "patterns")} inspected) — mark Pass or Fail"
                : Localization.CoreText.L("Cert.NotRunInteractive");
            return new HardwareQaItem(id, label, DiagnosticStatus.NotRun, summary);
        }

        var parts = new List<string>(5);
        if (qa is { SolidColorsInspected: > 0 })
            parts.Add($"{qa.SolidColorsInspected} test {(qa.SolidColorsInspected == 1 ? "pattern" : "patterns")} inspected");
        var screens = qa?.DisplayScreens ?? [];
        var failedScreens = screens.Where(s => s.ColorCheck == Display.ColorCheckState.Failed).ToList();
        var passedScreens = screens.Count(s => s.ColorCheck == Display.ColorCheckState.Passed);
        foreach (var s in failedScreens)
            parts.Add(Display.DisplayColorCheck.Summary(s));
        if (passedScreens > 0)
            parts.Add(failedScreens.Count == 0 && passedScreens == 1 ? Display.DisplayColorCheck.Summary(screens.First(s => s.ColorCheck == Display.ColorCheckState.Passed))
                : $"Color channels OK on {passedScreens} {(passedScreens == 1 ? "screen" : "screens")}");
        if (qa?.BlankScreen == Display.BlankScreenOutcome.Returned)
            parts.Add(Localization.CoreText.L("Cert.BlankScreenReturned"));
        else if (qa?.BlankScreen == Display.BlankScreenOutcome.DidNotReturn)
            parts.Add(Localization.CoreText.L("Cert.BlankScreenDark"));
        if (qa is { MaxTouchPoints: > 0 })
            parts.Add($"{qa.MaxTouchPoints}-point touch verified");
        if (!string.IsNullOrWhiteSpace(qa?.DisplayNotes))
            parts.Add(qa.DisplayNotes.Trim());
        if (parts.Count == 0)
            parts.Add(status == DiagnosticStatus.Ok ? Localization.CoreText.L("Cert.PanelClean") : status == DiagnosticStatus.Warning ? Localization.CoreText.L("Cert.PanelMinorBlemish") : Localization.CoreText.L("Cert.PanelDefect"));

        return new HardwareQaItem(id, label, status, string.Join(" · ", parts));
    }

    private static DiagnosticStatus MapPhysicalOutcome(PhysicalCheckOutcome outcome) => outcome switch
    {
        PhysicalCheckOutcome.Passed => DiagnosticStatus.Ok,
        PhysicalCheckOutcome.PassedWithNote => DiagnosticStatus.Warning,
        PhysicalCheckOutcome.Failed => DiagnosticStatus.Error,
        _ => DiagnosticStatus.NotRun,
    };

    private static DiagnosticStatus CombineStatus(DiagnosticStatus a, DiagnosticStatus b)
    {
        if (a == DiagnosticStatus.Error || b == DiagnosticStatus.Error) return DiagnosticStatus.Error;
        if (a == DiagnosticStatus.Warning || b == DiagnosticStatus.Warning) return DiagnosticStatus.Warning;
        if (a == DiagnosticStatus.Running || b == DiagnosticStatus.Running) return DiagnosticStatus.Running;
        if (a == DiagnosticStatus.Ok || b == DiagnosticStatus.Ok) return DiagnosticStatus.Ok;
        return DiagnosticStatus.NotRun;
    }
}
