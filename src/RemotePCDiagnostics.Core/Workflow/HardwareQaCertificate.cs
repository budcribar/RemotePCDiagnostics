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
    string? Verdict = null);

public sealed record QaBenchmarkSummary(
    string Mode,
    string? Headline,
    double? OverallPercent,
    bool CleanBoot,
    IReadOnlyList<QaBenchmarkMetric> Metrics)
{
    private static readonly BenchmarkKind[][] PrioritySlots =
    [
        [BenchmarkKind.BootTime, BenchmarkKind.DnsLookup],
        [BenchmarkKind.ProgramStart, BenchmarkKind.Speedometer],
        [BenchmarkKind.MemoryUsedMb, BenchmarkKind.Paging],
        [BenchmarkKind.EnabledStartupApps, BenchmarkKind.BackgroundProcesses],
        [BenchmarkKind.CpuMulti, BenchmarkKind.CpuSingle],
        [BenchmarkKind.DiskLatency, BenchmarkKind.IdleCpu],
    ];

    public const int MaxCertificateMetrics = 6;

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
            Headline: singleClean ? "Verified post-service performance · clean boot" : "Verified post-service performance",
            OverallPercent: null,
            CleanBoot: singleClean,
            Metrics: singleMetrics);
    }

    private static List<QaBenchmarkMetric> PickSingleRunMetrics(BenchmarkRun run, bool asBefore)
    {
        var list = new List<QaBenchmarkMetric>(MaxCertificateMetrics);
        var used = new HashSet<BenchmarkKind>();

        void AddKind(BenchmarkKind kind)
        {
            if (list.Count >= MaxCertificateMetrics || Benchmarks.Benchmarks.IsDeveloperKind(kind) || !used.Add(kind))
                return;
            if (run.Get(kind)?.Median is not { } val)
                return;
            var info = Benchmarks.Benchmarks.Info(kind);
            var text = info.Show(val);
            list.Add(new QaBenchmarkMetric(
                Kind: kind.ToString(),
                Label: info.Title,
                Before: asBefore ? text : null,
                After: asBefore ? null : text));
        }

        foreach (var slot in PrioritySlots)
        {
            var beforeCount = list.Count;
            foreach (var kind in slot)
            {
                AddKind(kind);
                if (list.Count > beforeCount) break;
            }
        }

        if (list.Count < MaxCertificateMetrics)
        {
            foreach (var info in Benchmarks.Benchmarks.All)
            {
                AddKind(info.Kind);
                if (list.Count >= MaxCertificateMetrics) break;
            }
        }

        return list;
    }

    private static List<QaBenchmarkMetric> PickComparisonMetrics(BenchmarkComparison cmp)
    {
        var byKind = cmp.Deltas
            .Where(d => d.Verdict != BenchmarkVerdict.NotMeasured && d.Before is not null && d.After is not null && !Benchmarks.Benchmarks.IsDeveloperKind(d.Info.Kind))
            .ToDictionary(d => d.Info.Kind);

        var list = new List<QaBenchmarkMetric>(MaxCertificateMetrics);
        var used = new HashSet<BenchmarkKind>();

        void AddDelta(BenchmarkDelta d)
        {
            if (list.Count >= MaxCertificateMetrics || !used.Add(d.Info.Kind))
                return;
            var verdict = d.Verdict switch
            {
                BenchmarkVerdict.Better => "better",
                BenchmarkVerdict.Worse => "worse",
                _ => "same",
            };
            var change = d.Verdict is BenchmarkVerdict.Better or BenchmarkVerdict.Worse
                ? d.ChangeSummary
                : "no change";
            list.Add(new QaBenchmarkMetric(
                Kind: d.Info.Kind.ToString(),
                Label: d.Info.Title,
                Before: d.Info.Show(d.Before!.Value),
                After: d.Info.Show(d.After!.Value),
                Change: change,
                Verdict: verdict));
        }

        foreach (var slot in PrioritySlots)
        {
            var beforeCount = list.Count;
            foreach (var kind in slot)
            {
                if (byKind.TryGetValue(kind, out var d))
                {
                    AddDelta(d);
                    break;
                }
            }
            _ = beforeCount;
        }

        if (list.Count < MaxCertificateMetrics)
        {
            foreach (var d in cmp.Deltas)
            {
                if (byKind.ContainsKey(d.Info.Kind))
                    AddDelta(d);
                if (list.Count >= MaxCertificateMetrics) break;
            }
        }

        return list;
    }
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
    QaBenchmarkSummary? Benchmark = null)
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

/// <summary>
/// Builds a self-contained, 1-page printable Buyer Hardware QA Certificate with an inline ISO/IEC 18004 vector QR badge and tamper-evident
/// SHA-256 digest for laptop refurbishers (eBay, Swappa, BackMarket) and repair shop bench QA — with zero hardware audio/USB dongles.
/// </summary>
public static class HardwareQaCertificate
{
    /// <summary>Canonical QA subsystem tree shared by the QA selection UI, runner, and grouped certificate report.</summary>
    public static IReadOnlyList<HardwareQaGroup> Groups =>
    [
        new("hardware-health", Localization.CoreText.L("Cert.GroupHardwareHealth"),
        [
            new("hardware", Localization.CoreText.L("Cert.Item.hardware"), DefaultSelected: true),
            new("battery", Localization.CoreText.L("Cert.Item.battery"), DefaultSelected: true),
            new("smart", Localization.CoreText.L("Cert.Item.smart"), DefaultSelected: true),
            new("sensors", Localization.CoreText.L("Cert.Item.sensors"), DefaultSelected: true),
            new("stability", Localization.CoreText.L("Cert.Item.stability"), DefaultSelected: true),
            new("usb", Localization.CoreText.L("Cert.Item.usb"), DefaultSelected: true),
            new("displays", Localization.CoreText.L("Cert.Item.displays"), DefaultSelected: true),
            new("device-sensors", Localization.CoreText.L("Cert.Item.device-sensors"), DefaultSelected: true),
            new("drive-self-test", Localization.CoreText.L("Cert.Item.drive-self-test"), DefaultSelected: true),
            new("cooling", Localization.CoreText.L("Cert.Item.cooling"), DefaultSelected: false),
        ]),
        new("performance", "Performance",
        [
            new("benchmark", "Performance & responsiveness benchmark", DefaultSelected: false),
        ]),
        new("stress", Localization.CoreText.L("Cert.GroupStress"),
        [
            new("cpu-stress", Localization.CoreText.L("Cert.Item.cpu-stress"), DefaultSelected: true),
            new("ram-test", Localization.CoreText.L("Cert.Item.ram-test"), DefaultSelected: true),
            new("disk-speed", Localization.CoreText.L("Cert.Item.disk-speed"), DefaultSelected: true),
            new("gpu-stress", Localization.CoreText.L("Cert.Item.gpu-stress"), DefaultSelected: true),
            new("gpu-memory", Localization.CoreText.L("Cert.Item.gpu-memory"), DefaultSelected: true),
        ]),
        new("peripherals", Localization.CoreText.L("Cert.GroupPeripherals"),
        [
            new("audio", Localization.CoreText.L("Cert.Item.audio"), DefaultSelected: true),
            new("webcam", Localization.CoreText.L("Cert.Item.webcam"), DefaultSelected: true),
        ]),
        // Someone at the bench does each of these by hand, so they get their own group on the QA page and the certificate.
        new("interactive", Localization.CoreText.L("Cert.GroupInteractive"),
        [
            new("keyboard", Localization.CoreText.L("Cert.Item.keyboard"), DefaultSelected: false),
            new("display", Localization.CoreText.L("Cert.Item.display"), DefaultSelected: false),
            // The QA page turns the pointer test on by default on PCs with a battery.
            new("pointer", Localization.CoreText.L("Cert.Item.pointer"), DefaultSelected: false),
            new("charger", Localization.CoreText.L("Cert.Item.charger"), DefaultSelected: false),
            new("usb-port", Localization.CoreText.L("Cert.Item.usb-port"), DefaultSelected: false),
            new("video-output", Localization.CoreText.L("Cert.Item.video-output"), DefaultSelected: false),
            new("ethernet", Localization.CoreText.L("Cert.Item.ethernet"), DefaultSelected: false),
        ]),
        new("windows-security", Localization.CoreText.L("Cert.GroupWindowsSecurity"),
        [
            new("drivers", Localization.CoreText.L("Cert.Item.drivers"), DefaultSelected: true),
            new("integrity", Localization.CoreText.L("Cert.Item.integrity"), DefaultSelected: true),
            new("security", Localization.CoreText.L("Cert.Item.security"), DefaultSelected: false),
        ]),
    ];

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
        "keyboard" or "display" or "pointer" or "charger" or "usb-port" or "video-output" or "ethernet" => Localization.CoreText.L("Cert.GroupInteractive"),
        "drivers" or "integrity" or "security" => Localization.CoreText.L("Cert.GroupWindowsSecurity"),
        _ => "",
    };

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
        bool? cleanBootBenchmark = null)
    {
        ArgumentNullException.ThrowIfNull(store);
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

        var vendorModel = sys is not null ? $"{sys.HardwareVendor} {sys.HardwareModel}".Trim() : "";
        if (string.IsNullOrWhiteSpace(vendorModel) && sys is not null)
            vendorModel = $"{sys.BoardVendor} {sys.BoardModel}".Trim();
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

        var items = new List<HardwareQaItem>
        {
            BuildSimpleItem("hardware", Localization.CoreText.L("Cert.Item.hardware"), hwRes,
                inv is { CoreFailedSections: 0 } ? $"{vendorModel} · S/N {serial}" : null),
            BuildAreaItem("battery", Localization.CoreText.L("Cert.Item.battery"), store.Get(ModuleSlugs.BatteryPower)),
            BuildAreaItem("smart", Localization.CoreText.L("Cert.Item.smart"), store.Get(ModuleSlugs.DriveHealth)),
            BuildSensorsItem(store.Get(ModuleSlugs.Sensors)),
            BuildStabilityItem(store),
            BuildSimpleItem("cpu-stress", Localization.CoreText.L("Cert.Item.cpu-stress"), store.Get(ModuleSlugs.CpuStress)),
            BuildSimpleItem("ram-test", Localization.CoreText.L("Cert.Item.ram-test"), store.Get(ModuleSlugs.MemoryTest)),
            BuildDiskSpeedItem(store.Get(ModuleSlugs.DiskSpeed)),
            BuildSimpleItem("gpu-stress", Localization.CoreText.L("Cert.Item.gpu-stress"), store.Get(ModuleSlugs.GpuStress)),
            BuildAudioItem(store.Get(ModuleSlugs.SpeakerToMic), store.Get(ModuleSlugs.MicToSpeaker)),
            BuildSimpleItem("webcam", Localization.CoreText.L("Cert.Item.webcam"), store.Get(ModuleSlugs.Webcam)),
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
            BuildAddedItem("usb", Localization.CoreText.L("Cert.Item.usb"), store.Get(ModuleSlugs.UsbPorts)),
            BuildAddedItem("displays", Localization.CoreText.L("Cert.Item.displays"), store.Get(ModuleSlugs.Displays)),
            BuildAddedItem("device-sensors", Localization.CoreText.L("Cert.Item.device-sensors"), store.Get(ModuleSlugs.DeviceSensors)),
            BuildAddedItem("drive-self-test", Localization.CoreText.L("Cert.Item.drive-self-test-short"), store.Get(ModuleSlugs.DriveSelfTest)),
            BuildAddedItem("cooling", Localization.CoreText.L("Cert.Item.cooling-short"), store.Get(ModuleSlugs.Cooling))).ToList();
        items.InsertRange(hardwareIndex, addedHardware);

        if (benchmarkSummary is not null)
        {
            items.Insert(hardwareIndex + addedHardware.Count, BuildBenchmarkItem(benchmarkSummary));
        }

        items.InsertRange(items.FindIndex(i => i.Id == "gpu-stress") + 1, RanOnly(
            BuildAddedItem("gpu-memory", Localization.CoreText.L("Cert.Item.gpu-memory-short"), store.Get(ModuleSlugs.GpuMemory))));

        // The NPU row closes the stress group, after the GPU rows.
        var npu = store.Get(ModuleSlugs.NpuTest);
        var stressGroupLabel = Localization.CoreText.L("Cert.GroupStress");
        if (includeNpuWhenNotRun || npu.Status != DiagnosticStatus.NotRun)
            items.Insert(items.FindLastIndex(i => GroupLabelFor(i.Id) == stressGroupLabel) + 1, BuildSimpleItem("npu", Localization.CoreText.L("Cert.Item.npu"), npu));
        items.InsertRange(items.FindIndex(i => i.Id == "display") + 1, RanOnly(
            BuildPointerItem(physicalQa),
            BuildAddedItem("charger", Localization.CoreText.L("Cert.Item.charger-short"), store.Get(ModuleSlugs.ChargerReplug)),
            BuildAddedItem("usb-port", Localization.CoreText.L("Cert.Item.usb-port-short"), store.Get(ModuleSlugs.UsbPortCheck)),
            BuildAddedItem("video-output", Localization.CoreText.L("Cert.Item.video-output-short"), store.Get(ModuleSlugs.DisplayOutputCheck)),
            BuildAddedItem("ethernet", Localization.CoreText.L("Cert.Item.ethernet-short"), store.Get(ModuleSlugs.EthernetPort))));

        items.Add(BuildAreaItem("drivers", Localization.CoreText.L("Cert.Item.drivers"), store.Get(ModuleSlugs.DeviceDrivers)));
        items.Add(BuildIntegrityItem(store.Get(ModuleSlugs.DismScanHealth), store.Get(ModuleSlugs.SfcVerifyOnly)));
        items.Add(BuildSecurityItem(store.Get(ModuleSlugs.SecurityAudit)));

        var skipDraftBenchmark = benchmarkSummary is null
            && stage == HardwareQaStage.Final
            && (draft?.IntakeBaselineRecorded == true || string.Equals(draft?.Benchmark?.Mode, "baseline", StringComparison.OrdinalIgnoreCase));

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

        for (var i = 0; i < items.Count; i++)
            items[i] = items[i] with { Group = GroupLabelFor(items[i].Id) };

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
            Benchmark: benchmarkSummary);
    }

    private static HardwareQaItem BuildBenchmarkItem(QaBenchmarkSummary summary)
    {
        var summaryText = summary.OverallPercent is { } pct && Math.Abs(pct) >= 1
            ? pct >= 0
                ? $"Overall {pct.ToString("0", CultureInfo.InvariantCulture)}% faster · {summary.Headline}"
                : $"Overall {Math.Abs(pct).ToString("0", CultureInfo.InvariantCulture)}% slower · {summary.Headline}"
            : summary.Headline ?? $"{summary.Metrics.Count} performance metrics recorded";
        return new HardwareQaItem("benchmark", "Performance & responsiveness benchmark", DiagnosticStatus.Ok, summaryText, Group: "Performance", Ran: true);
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
        };
        return JsonSerializer.Serialize(payload, SnapshotJsonOptions);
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
          .Append(".perf-box{background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;padding:10px 14px;margin-bottom:14px}")
          .Append(".perf-head{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap}")
          .Append(".perf-title{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#475569;font-weight:700}")
          .Append(".perf-sub{display:flex;align-items:center;gap:8px;font-size:12px;color:#334155;font-weight:600}")
          .Append(".perf-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px 12px;font-size:12px}")
          .Append(".perf-cell{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:6px 9px}")
          .Append(".perf-val{font-weight:700;color:#0f172a;font-size:12.5px;margin-top:1px;overflow-wrap:anywhere}")
          .Append(".perf-chg{font-size:11px;font-weight:700;margin-left:5px}")
          .Append(".perf-better{color:#065f46}.perf-worse{color:#991b1b}.perf-same{color:#64748b}")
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
          .Append("@media print{body{margin:0;padding:0}.cert-shell{border-width:1.5px;padding:14px 16px}.perf-box{padding:8px 10px;margin-bottom:10px}.perf-cell{padding:4px 7px}}")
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
            sb.Append(" · ").Append(E(Localization.CoreText.L("Cert.VerifiedBy", tech)));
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

        // Performance Benchmark Section (Intake baseline, Before -> After comparison, or standalone verified numbers)
        if (hasPerfSection && s.Benchmark is { } bench)
        {
            var isComparison = string.Equals(bench.Mode, "comparison", StringComparison.OrdinalIgnoreCase);
            var perfTitle = isComparison
                ? "Performance — Before → After"
                : s.Stage == HardwareQaStage.Intake || string.Equals(bench.Mode, "baseline", StringComparison.OrdinalIgnoreCase)
                    ? "Performance — Intake Baseline"
                    : "Performance — Verified Benchmark";
            sb.Append("<div class=\"perf-box\" data-testid=\"qa-performance\" data-perf-mode=\"").Append(E(bench.Mode)).Append("\">")
              .Append("<div class=\"perf-head\"><div class=\"perf-title\">").Append(E(perfTitle)).Append("</div><div class=\"perf-sub\">");
            if (!string.IsNullOrWhiteSpace(bench.Headline))
                sb.Append("<span>").Append(E(bench.Headline)).Append("</span>");
            if (bench.OverallPercent is { } pct && Math.Abs(pct) >= 1)
            {
                var badgeCls = pct >= 0 ? "pill-ok" : "pill-warn";
                var badgeText = pct >= 0
                    ? $"{pct.ToString("0", CultureInfo.InvariantCulture)}% FASTER"
                    : $"{Math.Abs(pct).ToString("0", CultureInfo.InvariantCulture)}% SLOWER";
                sb.Append("<span class=\"pill ").Append(badgeCls).Append("\" data-testid=\"qa-performance-overall\">").Append(E(badgeText)).Append("</span>");
            }
            sb.Append("</div></div><div class=\"perf-grid\">");
            foreach (var m in bench.Metrics)
            {
                var valText = isComparison && !string.IsNullOrWhiteSpace(m.Before) && !string.IsNullOrWhiteSpace(m.After)
                    ? $"{m.Before} → {m.After}"
                    : m.After ?? m.Before ?? "—";
                sb.Append("<div class=\"perf-cell\" data-perf-kind=\"").Append(E(m.Kind)).Append("\">")
                  .Append("<div class=\"spec-k\">").Append(E(m.Label)).Append("</div>")
                  .Append("<div class=\"perf-val\">").Append(E(valText));
                if (!string.IsNullOrWhiteSpace(m.Change))
                {
                    var chgCls = m.Verdict?.ToLowerInvariant() switch
                    {
                        "better" => "perf-better",
                        "worse" => "perf-worse",
                        _ => "perf-same",
                    };
                    sb.Append("<span class=\"perf-chg ").Append(chgCls).Append("\">(").Append(E(m.Change)).Append(")</span>");
                }
                sb.Append("</div></div>");
            }
            sb.Append("</div></div>");
        }

        // Subsystem Verification Table
        sb.Append("<table data-testid=\"qa-items-table\"><thead><tr><th>").Append(E(Localization.CoreText.L("Cert.ColSubsystem")))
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
            var (pillCls, pillText) = item.Cancelled
                ? ("pill-na", Localization.CoreText.L("Cert.PillStopped"))
                : item.Status switch
                {
                    DiagnosticStatus.Ok => ("pill-ok", Localization.CoreText.L("Cert.PillPass")),
                    DiagnosticStatus.Warning => ("pill-warn", Localization.CoreText.L("Cert.PillNote")),
                    DiagnosticStatus.Error => ("pill-err", Localization.CoreText.L("Cert.PillFail")),
                    DiagnosticStatus.Running => ("pill-na", Localization.CoreText.L("Cert.PillRunning")),
                    _ => ("pill-na", Localization.CoreText.L("Cert.PillNotRun")),
                };
            sb.Append("<tr data-qa-item=\"").Append(E(item.Id)).Append("\"><td><strong>").Append(E(item.Label)).Append("</strong></td>")
              .Append("<td><span class=\"pill ").Append(pillCls).Append("\">").Append(E(pillText)).Append("</span></td>")
              .Append("<td>").Append(E(item.Summary)).Append("</td></tr>");
        }
        sb.Append("</tbody></table>");

        if (b?.TechnicianNotes is { Length: > 0 } notes)
        {
            sb.Append("<div class=\"notes\" data-testid=\"qa-tech-notes\"><strong>").Append(E(Localization.CoreText.L("Cert.TechNotesLabel"))).Append("</strong> ").Append(E(notes)).Append("</div>");
        }

        sb.Append("<div class=\"footer\"><div>");
        if (b?.WarrantyFooter is { Length: > 0 } warranty)
            sb.Append("<div data-testid=\"qa-warranty\"><strong>").Append(E(warranty)).Append("</strong></div>");
        var generatedBy = b?.ShopName is { Length: > 0 } shop ? $"{shop} (Remote PC Diagnostics)" : "Remote PC Diagnostics";
        sb.Append("<div>").Append(E(Localization.CoreText.L("Cert.GeneratedLocallyBy", s.OperatingSystem, generatedBy))).Append("</div></div>")
          .Append("<div class=\"hash\">").Append(E(Localization.CoreText.L("Cert.DigestLabel", s.VerificationHash[..24]))).Append("</div></div>")
          .Append("</div></body></html>");

        return sb.ToString();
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
        var label = Localization.CoreText.L("Cert.Item.security");
        if (CheckEnableRules.IsTurnedOff(r))
            return new HardwareQaItem("security", label, DiagnosticStatus.NotRun, r.Message);
        if (r.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("security", label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRun"));
        var baseSummary = string.IsNullOrWhiteSpace(r.Message) ? r.Status.ToString() : r.Message;
        if (r.Report() is Security.SecurityAuditReport sec && sec.NeedsAttention.Count > 0)
        {
            var names = sec.NeedsAttention.Take(3).Select(f => f.Name).Where(n => !string.IsNullOrWhiteSpace(n)).ToList();
            if (names.Count > 0)
            {
                var suffix = string.Join("; ", names) + (sec.NeedsAttention.Count > 3 ? $" (+{sec.NeedsAttention.Count - 3} more)" : "");
                baseSummary = $"{baseSummary} — {suffix}";
            }
        }
        return new HardwareQaItem("security", label, r.Status, baseSummary, r.Cancelled);
    }

    private static HardwareQaItem BuildSensorsItem(DiagnosticResult r)
    {
        var label = Localization.CoreText.L("Cert.Item.sensors");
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
        var label = Localization.CoreText.L("Cert.Item.disk-speed");
        if (r.Status == DiagnosticStatus.NotRun)
            return new HardwareQaItem("disk-speed", label, DiagnosticStatus.NotRun, Localization.CoreText.L("Cert.NotRun"));
        if (r.Report() is DiskSpeedReport dr && dr.SequentialReadMBps is { } sr && dr.SequentialWriteMBps is { } sw)
            return new HardwareQaItem("disk-speed", label, r.Status,
                $"Seq read {sr:0} MB/s · Seq write {sw:0} MB/s · {dr.DataErrors} data errors", r.Cancelled);
        return new HardwareQaItem("disk-speed", label, r.Status, r.Message, r.Cancelled);
    }

    private static HardwareQaItem BuildAudioItem(DiagnosticResult spkToMic, DiagnosticResult micToSpk)
    {
        var label = Localization.CoreText.L("Cert.Item.audio");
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

    private static HardwareQaItem BuildIntegrityItem(DiagnosticResult dism, DiagnosticResult sfc)
    {
        const string label = "Windows image & system files";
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
        var label = Localization.CoreText.L("Cert.Item.stability");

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
        var label = Localization.CoreText.L("Cert.Item.pointer");
        var status = MapPhysicalOutcome(qa?.PointerOutcome ?? PhysicalCheckOutcome.NotRun);
        var summary = !string.IsNullOrWhiteSpace(qa?.PointerSummary) ? qa.PointerSummary.Trim()
            : status == DiagnosticStatus.NotRun ? Localization.CoreText.L("Cert.NotRunInteractive")
            : status == DiagnosticStatus.Ok ? Localization.CoreText.L("Cert.VerifiedByTech") : Localization.CoreText.L("Cert.Failed");
        return new HardwareQaItem(id, label, status, summary);
    }

    private static HardwareQaItem BuildKeyboardItem(PhysicalBenchQaSnapshot? qa)
    {
        const string id = "keyboard";
        var label = Localization.CoreText.L("Cert.Item.keyboard-short");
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
        var label = Localization.CoreText.L("Cert.Item.display-short");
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
