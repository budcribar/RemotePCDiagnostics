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
    public static readonly (string Text, string What)[] ResetTexts =
    [
        ("GPU HANG", "The graphics driver found the GPU hung and reset it"),
        ("ring gfx timeout", "The graphics driver found the GPU hung and reset it"),
        ("GPU reset", "The graphics driver reset the GPU"),
        ("GPU recovery", "The graphics driver reset the GPU"),
        ("Resetting chip", "The graphics driver reset the GPU"),
        ("engine reset", "The graphics driver reset part of the GPU"),
        ("NVRM: Xid", "The NVIDIA driver reported a GPU error (Xid)"),
        ("flip_done timed out", "A screen update timed out in the graphics driver"),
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
        ResetTexts.FirstOrDefault(r => message.Contains(r.Text, StringComparison.OrdinalIgnoreCase)).What ?? "The graphics driver reset the GPU";

    public static AreaReport Build(DisplaySnapshot snapshot, IReadOnlyList<WinEvent>? resets)
    {
        var report = DisplayAnalysis.Build(snapshot, resets, null);
        var cards = report.Cards.Select(c => c.Id switch
        {
            "resets" when c.ErrorText is not null => c with { ErrorText = "The kernel log couldn't be read." },
            // Each row's evidence holds the kernel's own line, which says what kind of hang or reset it was.
            "resets" => c with
            {
                EmptyText = "The kernel logged no graphics hangs or resets.",
                Rows = c.Rows.Select(r => r.Values.Count > 1 && r.Values[1] == TdrText ? r with { Values = [r.Values[0], WhatOf(r.Detail ?? ""), .. r.Values.Skip(2)] } : r).ToList(),
            },
            _ => c,
        }).ToList();
        return report with { Cards = cards };
    }
}
