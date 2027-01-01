using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Linux drive self-test check: reads physical drives from <see cref="LinuxBlockDevices"/> and queries SMART
/// self-test status and log history via <c>smartctl -i -H -l selftest -j</c>.
/// </summary>
public sealed class LinuxDriveSelfTestCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null)
    : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.DriveSelfTest;
    public override Guid Id => ModuleIds.DriveSelfTest;
    public override string DisplayName => "Drive self-test";
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.Failed");

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.ReportStep(1, 2, "Discovering physical drives…");
        var drives = LinuxBlockDevices.Read(Files);
        if (drives.Count == 0)
        {
            var empty = new AreaCard("drives", "Physical drives", AreaLevel.Neutral, "No drives found", "/sys/block", ["Drive", "Status"], []);
            return new AreaReport([empty], "No physical drives found", DiagnosticStatus.Ok);
        }

        progress?.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.ReadingLogs", drives.Count));
        var cards = new List<AreaCard>();
        var smartctlMissing = false;
        var permissionNeeded = false;

        foreach (var drive in drives)
        {
            ct.ThrowIfCancellationRequested();
            var label = string.IsNullOrWhiteSpace(drive.Model) ? drive.DevicePath : $"{drive.Model} ({drive.DevicePath})";
            var smartArgs = new[] { "-i", "-H", "-l", "selftest", "-j", drive.DevicePath };
            var res = Commands is not null
                ? await Commands.RunAdminToolAsync("smartctl", smartArgs, ct).ConfigureAwait(false)
                : null;
            if (res is null || IsSmartctlMissing(res))
            {
                smartctlMissing = true;
                var installAction = new AreaAction(RemediationKind.InstallLinuxTool, "Install smartmontools", "smartmontools", "smartmontools (smartctl)");
                cards.Add(new AreaCard("drive-" + drive.Name, label, AreaLevel.Warning, "smartctl not installed",
                    global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.InstallSmartmontools"), ["Item", "Value"],
                    [new AreaRow(AreaLevel.Warning, ["Self-test status", "smartctl not installed"])],
                    Actions: [installAction]));
                continue;
            }

            var parsed = ParseSmartctlJson(res.StdOut);
            if (parsed.PermissionDenied || SystemCommandRunner.AgentFailure(res) is not null)
            {
                permissionNeeded = true;
                var reason = SystemCommandRunner.AgentFailure(res) ?? parsed.Error ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.RootRequired");
                cards.Add(new AreaCard("drive-" + drive.Name, label, AreaLevel.Warning, "Needs root privileges",
                    global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.RootOrAgentMeta"), ["Item", "Value"],
                    [new AreaRow(AreaLevel.Warning, ["Self-test status", "Needs root / Agent privileges"], Detail: reason)]));
                continue;
            }

            var rows = new List<AreaRow>
            {
                new(AreaLevel.Neutral, ["Drive", $"{drive.Bus} {drive.MediaType}{(drive.SizeBytes is > 0 ? $" ({drive.SizeBytes.Value / (1024.0 * 1024 * 1024):0.#} GB)" : "")}"]),
                new(parsed.HealthPassed == false ? AreaLevel.Error : AreaLevel.Ok, ["SMART overall health", parsed.HealthPassed switch
                {
                    true => "PASSED",
                    false => "FAILED",
                    null => parsed.Error ?? "Not reported",
                }]),
            };

            if (parsed.Entries.Count == 0)
            {
                rows.Add(new(AreaLevel.Neutral, ["Self-test log", "No self-tests recorded yet"]));
            }
            else
            {
                foreach (var entry in parsed.Entries.Take(5))
                {
                    var detail = entry.Hours.HasValue ? $"At {entry.Hours.Value.ToString(CultureInfo.InvariantCulture)} power-on hours" : null;
                    rows.Add(new(entry.Failed ? AreaLevel.Error : AreaLevel.Ok, [entry.Type, entry.Status], Detail: detail));
                }
            }

            var cardLevel = parsed.HealthPassed == false || parsed.Entries.Any(e => e.Failed) ? AreaLevel.Error : AreaLevel.Ok;
            cards.Add(new AreaCard("drive-" + drive.Name, label, cardLevel,
                cardLevel == AreaLevel.Error ? "Failure recorded" : $"{parsed.Entries.Count} self-test log entry/entries",
                "smartctl", ["Item", "Result"], rows, PreserveRowOrder: true));
        }

        var status = AreaReport.Worst(cards.Select(c => c.Level));
        var summary = status == DiagnosticStatus.Error
            ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.FailureDetected")
            : smartctlMissing
                ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.InstallSmartctlSummary")
                : permissionNeeded
                    ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.RootSummary")
                    : $"{AreaModuleBase.Plural(drives.Count, "drive")} checked — no self-test failures";
        var couldNotRun = smartctlMissing || permissionNeeded ? summary : null;
        return new AreaReport(cards, summary, status) { CouldNotRunReason = couldNotRun };
    }

    private static bool IsSmartctlMissing(Core.Osquery.ProcessResult res) =>
        res.ExitCode != 0
        && string.IsNullOrWhiteSpace(res.StdOut)
        && (res.StdErr.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase)
            || res.StdErr.Contains("not found", StringComparison.OrdinalIgnoreCase));

    public sealed record SmartSelfTestEntry(string Type, string Status, bool Failed, long? Hours);
    public sealed record SmartctlParseResult(bool? HealthPassed, IReadOnlyList<SmartSelfTestEntry> Entries, bool PermissionDenied, string? Error);

    public static SmartctlParseResult ParseSmartctlJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return new(null, [], false, "No output from smartctl.");
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            string? error = null;
            var permDenied = false;

            if (root.TryGetProperty("smartctl", out var sc) && sc.TryGetProperty("messages", out var msgs) && msgs.ValueKind == JsonValueKind.Array)
            {
                foreach (var m in msgs.EnumerateArray())
                {
                    var txt = m.TryGetProperty("string", out var s) ? s.GetString() : null;
                    if (string.IsNullOrWhiteSpace(txt)) continue;
                    error ??= txt;
                    if (txt.Contains("Permission denied", StringComparison.OrdinalIgnoreCase)
                        || txt.Contains("Operation not permitted", StringComparison.OrdinalIgnoreCase))
                        permDenied = true;
                }
            }

            bool? passed = null;
            if (root.TryGetProperty("smart_status", out var status) && status.TryGetProperty("passed", out var p) && p.ValueKind is JsonValueKind.True or JsonValueKind.False)
                passed = p.GetBoolean();

            var entries = new List<SmartSelfTestEntry>();
            if (root.TryGetProperty("ata_smart_self_test_log", out var ataLog)
                && ataLog.TryGetProperty("standard", out var std)
                && std.TryGetProperty("table", out var table)
                && table.ValueKind == JsonValueKind.Array)
            {
                foreach (var row in table.EnumerateArray())
                {
                    var type = row.TryGetProperty("type", out var t) && t.TryGetProperty("string", out var ts) ? ts.GetString() ?? "Self-test" : "Self-test";
                    var st = row.TryGetProperty("status", out var s) && s.TryGetProperty("string", out var ss) ? ss.GetString() ?? "Unknown" : "Unknown";
                    var failed = row.TryGetProperty("status", out var s2) && s2.TryGetProperty("passed", out var sp) && sp.ValueKind == JsonValueKind.False;
                    long? hrs = row.TryGetProperty("lifetime_hours", out var lh) && lh.TryGetInt64(out var h) ? h : null;
                    entries.Add(new(type, st, failed, hrs));
                }
            }
            else if (root.TryGetProperty("nvme_self_test_log", out var nvmeLog)
                && nvmeLog.TryGetProperty("table", out var nvmeTable)
                && nvmeTable.ValueKind == JsonValueKind.Array)
            {
                foreach (var row in nvmeTable.EnumerateArray())
                {
                    var type = row.TryGetProperty("self_test_code", out var t) && t.TryGetProperty("string", out var ts) ? ts.GetString() ?? "NVMe self-test" : "NVMe self-test";
                    var st = row.TryGetProperty("self_test_result", out var s) && s.TryGetProperty("string", out var ss) ? ss.GetString() ?? "Unknown" : "Unknown";
                    var failed = st.Contains("fail", StringComparison.OrdinalIgnoreCase);
                    long? hrs = row.TryGetProperty("power_on_hours", out var poh) && poh.TryGetInt64(out var h) ? h : null;
                    entries.Add(new(type, st, failed, hrs));
                }
            }

            return new(passed, entries, permDenied, error);
        }
        catch (JsonException)
        {
            return new(null, [], json.Contains("Permission denied", StringComparison.OrdinalIgnoreCase), "Could not parse smartctl output.");
        }
    }
}
