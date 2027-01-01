using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Display;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Displays &amp; video outputs on Linux (the Windows check is RemotePCDiagnostics.Modules.Displays). The monitors, their EDID and the
/// graphics cards' outputs come from DRM (<see cref="LinuxDisplaySource"/>), and the display driver resets from the kernel log: the
/// graphics drivers' hang and reset messages over the last 30 days, judged by the same rules as Windows' display driver resets. The BIOS's
/// video port settings are a Windows-only reading (HP, Lenovo and Dell's WMI), so that card isn't shown.
/// </summary>
public sealed class LinuxDisplaysCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log) : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.Displays;
    public override Guid Id => ModuleIds.Displays;
    public override string DisplayName => global::RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(Name, "Displays & video outputs");
    protected override string FailedMessage => "The displays couldn't be read.";

    /// <summary>Kernel log text a graphics driver writes when the GPU hung or it reset it (i915, xe, amdgpu, nouveau, nvidia), and what to call it.</summary>
    public static (string Text, string What)[] ResetTexts =>
    [
        ("GPU HANG", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.GpuHungReset")),
        ("ring gfx timeout", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.GpuHungReset")),
        ("GPU reset", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.GpuReset")),
        ("GPU recovery", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.GpuReset")),
        ("Resetting chip", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.GpuReset")),
        ("engine reset", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.GpuPartReset")),
        ("NVRM: Xid", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.NvidiaXid")),
        ("flip_done timed out", global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.FlipTimeout")),
    ];

    /// <summary>The Windows display driver each Linux graphics driver stands for, so a reset is tied to the right graphics card.</summary>
    private static readonly (string Linux, string Windows)[] DriverServices =
        [("amdgpu", "amdkmdag"), ("radeon", "amdkmdag"), ("nvidia", "nvlddmkm"), ("nouveau", "nvlddmkm"), ("NVRM", "nvlddmkm"), ("i915", "igfx"), ("xe", "igfx")];

    private const string TdrText = "Display driver stopped responding and recovered (TDR)";

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Displays.Monitors"));
        var snapshot = await new LinuxDisplaySource(Files).ReadAsync(ct).ConfigureAwait(false);
        if (snapshot.Error is { } err) LogWarn($"{Name}: display configuration unreadable: {err}");
        else Log($"{Name}: {snapshot.Outputs.Count} outputs, {snapshot.Monitors.Count} monitors");

        progress.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Progress.Linux.DisplayResets"));
        var since = $"-{GraphicsDriverCrashes.Days}d";
        var kernel = await RunAsync("journalctl", ["--dmesg", "--since", since, "--priority", "0..4", "--output", "json", "--no-pager"], ct).ConfigureAwait(false);
        var resets = kernel is null ? null : Resets(LinuxJournal.Parse(kernel));
        Log($"{Name}: resets={resets?.Count.ToString(CultureInfo.InvariantCulture) ?? "n/a"}");
        return Build(snapshot, resets);
    }

    /// <summary>The graphics hang and reset lines, as the display driver reset events Windows logs (Display 4101).</summary>
    public static IReadOnlyList<WinEvent> Resets(IEnumerable<JournalEntry> entries)
    {
        var list = new List<WinEvent>();
        foreach (var e in entries)
        {
            if (!ResetTexts.Any(r => e.Message.Contains(r.Text, StringComparison.OrdinalIgnoreCase))) continue;
            var driver = e.Message.Split(' ', 2)[0];
            var service = DriverServices.FirstOrDefault(d => driver.Equals(d.Linux, StringComparison.OrdinalIgnoreCase)
                || e.Message.StartsWith(d.Linux + ":", StringComparison.OrdinalIgnoreCase)).Windows ?? "";
            list.Add(new WinEvent(e.Time, "kernel", "Display", 4101, 3, e.Message, [service], new Dictionary<string, string>()));
        }
        return list;
    }

    /// <summary>What a reset row says it was: the first matching kernel text, or a plain reset.</summary>
    public static string WhatOf(string message) =>
        ResetTexts.FirstOrDefault(r => message.Contains(r.Text, StringComparison.OrdinalIgnoreCase)).What ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.GpuReset");

    public static AreaReport Build(DisplaySnapshot snapshot, IReadOnlyList<WinEvent>? resets)
    {
        var report = DisplayAnalysis.Build(snapshot, resets, null);
        var cards = report.Cards.Select(c => c.Id switch
        {
            "resets" when c.ErrorText is not null => c with { ErrorText = global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.KernelLogUnreadable") },
            // Each row's evidence holds the kernel's own line, which says what kind of hang or reset it was.
            "resets" => c with
            {
                EmptyText = global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Displays.NoResets"),
                Rows = c.Rows.Select(r => r.Values.Count > 1 && r.Values[1] == TdrText ? r with { Values = [r.Values[0], WhatOf(r.Detail ?? ""), .. r.Values.Skip(2)] } : r).ToList(),
            },
            _ => c,
        }).ToList();
        return report with { Cards = cards };
    }
}
