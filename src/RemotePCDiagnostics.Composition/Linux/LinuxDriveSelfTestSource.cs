using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Storage;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Linux backend for <see cref="DriveSelfTestModule"/>: discovers physical drives via <see cref="LinuxBlockDevices"/> and drives
/// ATA SMART / NVMe Device Self-test operations (<c>list</c>, <c>status</c>, <c>start</c>, <c>abort</c>) through <c>smartctl</c>
/// (elevated via the root Agent when needed), so Linux gets the exact same Short/Extended self-test UI, live progress, Cancel,
/// and MCP <c>start_test DriveSelfTest</c> support as Windows.
/// </summary>
public sealed class LinuxDriveSelfTestSource(LinuxSystemFiles files, SystemCommandRunner? commands = null) : IDriveSelfTestSource
{
    private readonly object _gate = new();
    private readonly SemaphoreSlim _installGate = new(1, 1);
    private bool _smartmontoolsInstallAttempted;
    private List<LinuxBlockDevice> _cachedDrives = [];

    public async Task<SelfTestReply> RunAsync(IReadOnlyList<string> args, CancellationToken ct)
    {
        if (args.Count == 0)
            return SelfTestReply.Failed("Missing drive self-test command.");

        if (commands is null)
            return SelfTestReply.Failed(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.NoCommandRunner"), noAgent: true);

        var verb = args[0].Trim().ToLowerInvariant();
        if (verb == "list")
            return await ListAsync(ct).ConfigureAwait(false);

        if (args.Count < 2 || !int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out var disk))
            return SelfTestReply.Failed("Invalid disk number.");

        var dev = GetDrive(disk);
        if (dev is null)
            return SelfTestReply.Failed(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.DiskDisconnected", disk));

        switch (verb)
        {
            case "status":
                return await QuerySingleAsync(disk, dev, ct).ConfigureAwait(false);

            case "start":
            {
                if (args.Count < 3)
                    return SelfTestReply.Failed(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.MissingKind"));
                var kindArg = args[2].Trim().ToLowerInvariant();
                var smartctlKind = kindArg == "extended" ? "long" : "short";
                var startRes = await RunSmartctlAsync(["-t", smartctlKind, "-j", dev.DevicePath], ct).ConfigureAwait(false);
                if (CheckSmartctlError(startRes) is { } err)
                    return err;
                return await QuerySingleAsync(disk, dev, ct).ConfigureAwait(false);
            }

            case "abort":
            {
                var abortRes = await RunSmartctlAsync(["-X", "-j", dev.DevicePath], ct).ConfigureAwait(false);
                if (CheckSmartctlError(abortRes) is { } err)
                    return err;
                return await QuerySingleAsync(disk, dev, ct).ConfigureAwait(false);
            }

            default:
                return SelfTestReply.Failed($"Unknown self-test command '{verb}'.");
        }
    }

    private async Task<SelfTestReply> ListAsync(CancellationToken ct)
    {
        var drives = LinuxBlockDevices.Read(files);
        lock (_gate) _cachedDrives = [.. drives];

        var answers = new List<SelfTestDriveAnswer>(drives.Count);
        for (var i = 0; i < drives.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var d = drives[i];
            var res = await RunSmartctlAsync(["-i", "-H", "-c", "-l", "selftest", "-j", d.DevicePath], ct).ConfigureAwait(false);
            if (IsSmartctlMissing(res))
                return SelfTestReply.Failed("smartmontools (smartctl) isn't installed on this PC. Install smartmontools to run drive self-tests.");
            if (res is null || SystemCommandRunner.AgentFailure(res) is not null)
                return SelfTestReply.Failed(SystemCommandRunner.AgentFailure(res) ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.RootAgentRequired"), noAgent: !commands!.HasAdminRights);

            answers.Add(BuildDriveAnswer(i, d, res.StdOut));
        }

        return new SelfTestReply(new SelfTestAnswer { Drives = answers }, null);
    }

    private async Task<SelfTestReply> QuerySingleAsync(int disk, LinuxBlockDevice d, CancellationToken ct)
    {
        var res = await RunSmartctlAsync(["-i", "-H", "-c", "-l", "selftest", "-j", d.DevicePath], ct).ConfigureAwait(false);
        if (CheckSmartctlError(res) is { } err)
            return err;

        var answer = BuildDriveAnswer(disk, d, res!.StdOut);
        var keepingAwake = answer.Decoded?.IsRunning == true;
        return new SelfTestReply(new SelfTestAnswer { Drives = [answer], KeepingAwake = keepingAwake }, null);
    }

    private LinuxBlockDevice? GetDrive(int disk)
    {
        lock (_gate)
        {
            if (_cachedDrives.Count == 0)
                _cachedDrives = [.. LinuxBlockDevices.Read(files)];
            return disk >= 0 && disk < _cachedDrives.Count ? _cachedDrives[disk] : null;
        }
    }

    private async Task<ProcessResult?> RunSmartctlAsync(IReadOnlyList<string> args, CancellationToken ct)
    {
        var res = await commands!.RunAdminToolAsync("smartctl", args, ct).ConfigureAwait(false);
        if (IsSmartctlMissing(res) && await TryInstallSmartmontoolsAsync(ct).ConfigureAwait(false))
            res = await commands!.RunAdminToolAsync("smartctl", args, ct).ConfigureAwait(false);
        return res;
    }

    private async Task<bool> TryInstallSmartmontoolsAsync(CancellationToken ct)
    {
        if (commands is null || !commands.HasAdminRights)
            return false;

        await _installGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_smartmontoolsInstallAttempted)
                return false;
            _smartmontoolsInstallAttempted = true;

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMinutes(5));
            var updateTimeout = TimeSpan.FromMinutes(2);
            var installTimeout = TimeSpan.FromMinutes(3);
            if (File.Exists("/usr/bin/apt-get") || File.Exists("/bin/apt-get"))
            {
                _ = await commands.RunAdminToolAsync("apt-get", ["update"], updateTimeout, cts.Token).ConfigureAwait(false);
                var res = await commands.RunAdminToolAsync("apt-get", ["install", "-y", "smartmontools"], installTimeout, cts.Token).ConfigureAwait(false);
                return res is { ExitCode: 0 };
            }
            if (File.Exists("/usr/bin/dnf") || File.Exists("/bin/dnf"))
            {
                var res = await commands.RunAdminToolAsync("dnf", ["install", "-y", "smartmontools"], installTimeout, cts.Token).ConfigureAwait(false);
                return res is { ExitCode: 0 };
            }
            if (File.Exists("/usr/bin/pacman") || File.Exists("/bin/pacman"))
            {
                var res = await commands.RunAdminToolAsync("pacman", ["-S", "--noconfirm", "smartmontools"], installTimeout, cts.Token).ConfigureAwait(false);
                return res is { ExitCode: 0 };
            }
            if (File.Exists("/usr/bin/zypper") || File.Exists("/bin/zypper"))
            {
                var res = await commands.RunAdminToolAsync("zypper", ["--non-interactive", "install", "smartmontools"], installTimeout, cts.Token).ConfigureAwait(false);
                return res is { ExitCode: 0 };
            }
        }
        catch
        {
            // Fall through and surface the missing-smartmontools message.
        }
        finally
        {
            _installGate.Release();
        }
        return false;
    }

    private SelfTestReply? CheckSmartctlError(ProcessResult? res)
    {
        if (IsSmartctlMissing(res))
            return SelfTestReply.Failed("smartmontools (smartctl) isn't installed on this PC. Install smartmontools to run drive self-tests.");
        if (res is null || SystemCommandRunner.AgentFailure(res) is not null)
            return SelfTestReply.Failed(SystemCommandRunner.AgentFailure(res) ?? "Root privileges (Agent) are required to run drive self-tests.", noAgent: !commands!.HasAdminRights);
        return null;
    }

    private static bool IsSmartctlMissing(ProcessResult? res) =>
        res is not null
        && res.ExitCode != 0
        && string.IsNullOrWhiteSpace(res.StdOut)
        && (res.StdErr.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase)
            || res.StdErr.Contains("not found", StringComparison.OrdinalIgnoreCase));

    public static SelfTestDriveAnswer BuildDriveAnswer(int disk, LinuxBlockDevice d, string? json)
    {
        var model = string.IsNullOrWhiteSpace(d.Model) ? d.DevicePath : d.Model.Trim();
        var bus = d.Bus;
        var decoded = ParseSmartctlState(disk, model, bus, json);
        var proto = decoded.Protocol switch
        {
            SelfTestProtocol.Nvme => "nvme",
            SelfTestProtocol.Ata => "ata",
            _ => "",
        };
        return new SelfTestDriveAnswer
        {
            Disk = disk,
            Model = model,
            Bus = bus,
            Protocol = proto,
            Error = decoded.ReadError,
            Decoded = decoded,
        };
    }

    /// <summary>Parses <c>smartctl -i -H -c -l selftest -j</c> JSON into a <see cref="SelfTestDriveState"/>.</summary>
    public static SelfTestDriveState ParseSmartctlState(int disk, string model, string bus, string? json)
    {
        if (SelfTestDecoder.BusReason(bus) is { } busWhy)
            return new SelfTestDriveState(disk, model, bus, SelfTestProtocol.None, busWhy, null, null, null, null, []);

        if (string.IsNullOrWhiteSpace(json))
            return new SelfTestDriveState(disk, model, bus, SelfTestProtocol.None, "smartctl returned no output for this drive.", null, null, null, null, [], ReadError: "No output from smartctl.");

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string? message = null;
            var permDenied = false;
            if (root.TryGetProperty("smartctl", out var sc) && sc.TryGetProperty("messages", out var msgs) && msgs.ValueKind == JsonValueKind.Array)
            {
                foreach (var m in msgs.EnumerateArray())
                {
                    var txt = m.TryGetProperty("string", out var s) ? s.GetString() : null;
                    if (string.IsNullOrWhiteSpace(txt)) continue;
                    message ??= txt;
                    if (txt.Contains("Permission denied", StringComparison.OrdinalIgnoreCase)
                        || txt.Contains("Operation not permitted", StringComparison.OrdinalIgnoreCase))
                        permDenied = true;
                }
            }

            if (permDenied)
                return new SelfTestDriveState(disk, model, bus, SelfTestProtocol.None,
                    global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.RootTheAgentRequired"), null, null, null, null, [], ReadError: message);

            var devType = root.TryGetProperty("device", out var devEl) && devEl.TryGetProperty("protocol", out var protoEl)
                ? protoEl.GetString() ?? ""
                : "";
            var isNvme = devType.Contains("NVMe", StringComparison.OrdinalIgnoreCase)
                || string.Equals(bus, "NVMe", StringComparison.OrdinalIgnoreCase)
                || root.TryGetProperty("nvme_self_test_log", out _)
                || root.TryGetProperty("nvme_smart_health_information_log", out _);
            var isAta = !isNvme && (devType.Contains("ATA", StringComparison.OrdinalIgnoreCase)
                || root.TryGetProperty("ata_smart_data", out _)
                || root.TryGetProperty("ata_smart_self_test_log", out _));

            var protocol = isNvme ? SelfTestProtocol.Nvme : isAta ? SelfTestProtocol.Ata : SelfTestProtocol.None;
            if (protocol == SelfTestProtocol.None)
                return new SelfTestDriveState(disk, model, bus, SelfTestProtocol.None,
                    message ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.NoProtocolSupport"), null, null, null, null, [], ReadError: message);

            var log = new List<SelfTestLogEntry>();
            int? shortMins = null;
            int? extMins = null;
            SelfTestKind? running = null;
            int? percentDone = null;
            SelfTestOutcome? execOutcome = null;
            string? unsupported = null;

            if (isNvme)
            {
                shortMins = SelfTestDecoder.NvmeShortMinutes;
                if (root.TryGetProperty("nvme_controller_id", out _)) { }
                if (root.TryGetProperty("nvme_extended_self_test_time", out var edstt) && edstt.TryGetInt32(out var em) && em > 0)
                    extMins = em;

                if (root.TryGetProperty("nvme_self_test_log", out var nvmeLog))
                {
                    if (nvmeLog.TryGetProperty("current_self_test_operation", out var curOp)
                        && curOp.TryGetProperty("value", out var opVal) && opVal.TryGetInt32(out var opCode))
                    {
                        var kindCode = opCode & 0x0F;
                        if (kindCode == 1) running = SelfTestKind.Short;
                        else if (kindCode == 2) running = SelfTestKind.Extended;
                    }
                    if (running is not null && nvmeLog.TryGetProperty("current_self_test_completion_percent", out var pctEl) && pctEl.TryGetInt32(out var pct))
                        percentDone = Math.Clamp(pct, 0, 100);

                    if (nvmeLog.TryGetProperty("table", out var table) && table.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var row in table.EnumerateArray())
                        {
                            var typeStr = row.TryGetProperty("self_test_code", out var tc) && tc.TryGetProperty("string", out var tcs)
                                ? tcs.GetString() ?? "Self-test"
                                : "Self-test";
                            var kind = typeStr.Contains("Extended", StringComparison.OrdinalIgnoreCase) ? SelfTestKind.Extended
                                : typeStr.Contains("Short", StringComparison.OrdinalIgnoreCase) ? SelfTestKind.Short
                                : (SelfTestKind?)null;
                            var resStr = row.TryGetProperty("self_test_result", out var sr) && sr.TryGetProperty("string", out var srs)
                                ? srs.GetString() ?? ""
                                : "";
                            var resVal = row.TryGetProperty("self_test_result", out var sr2) && sr2.TryGetProperty("value", out var srv) && srv.TryGetInt32(out var rv)
                                ? rv : -1;
                            var outcome = MapNvmeOutcome(resVal, resStr);
                            long poh = row.TryGetProperty("power_on_hours", out var pohEl) && pohEl.TryGetInt64(out var h) ? h : 0;
                            ulong? lba = row.TryGetProperty("failing_lba", out var lbaEl) && lbaEl.TryGetUInt64(out var fl) ? fl : null;
                            int? seg = row.TryGetProperty("failed_segment", out var segEl) && segEl.TryGetInt32(out var sg) ? sg : null;
                            log.Add(new SelfTestLogEntry(kind, kind == SelfTestKind.Short ? "Short" : kind == SelfTestKind.Extended ? "Extended" : typeStr,
                                outcome, 0, poh, lba, seg, resStr));
                        }
                    }
                }
                else
                {
                    unsupported = global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.DriveSelfTest.NoNvmeSelfTest");
                }
            }
            else
            {
                if (root.TryGetProperty("ata_smart_data", out var ataData) && ataData.TryGetProperty("self_test", out var st))
                {
                    if (st.TryGetProperty("polling_minutes", out var pm))
                    {
                        if (pm.TryGetProperty("short", out var sm) && sm.TryGetInt32(out var sMin) && sMin > 0) shortMins = sMin;
                        if (pm.TryGetProperty("extended", out var em) && em.TryGetInt32(out var eMin) && eMin > 0) extMins = eMin;
                    }
                    if (st.TryGetProperty("status", out var statusObj))
                    {
                        var stStr = statusObj.TryGetProperty("string", out var ss) ? ss.GetString() ?? "" : "";
                        var stVal = statusObj.TryGetProperty("value", out var sv) && sv.TryGetInt32(out var v) ? v : -1;
                        var passedFlag = statusObj.TryGetProperty("passed", out var pf) && pf.ValueKind is JsonValueKind.True or JsonValueKind.False
                            ? pf.GetBoolean()
                            : (bool?)null;
                        execOutcome = MapAtaOutcome(stVal, stStr, passedFlag);
                        if (execOutcome == SelfTestOutcome.InProgress)
                        {
                            var rem = statusObj.TryGetProperty("remaining_percent", out var rp) && rp.TryGetInt32(out var remPct) ? remPct : 100;
                            percentDone = Math.Clamp(100 - rem, 0, 100);
                        }
                    }
                }

                if (root.TryGetProperty("ata_smart_self_test_log", out var ataLog)
                    && ataLog.TryGetProperty("standard", out var std)
                    && std.TryGetProperty("table", out var table)
                    && table.ValueKind == JsonValueKind.Array)
                {
                    foreach (var row in table.EnumerateArray())
                    {
                        var typeStr = row.TryGetProperty("type", out var t) && t.TryGetProperty("string", out var ts) ? ts.GetString() ?? "Self-test" : "Self-test";
                        var kind = typeStr.Contains("Extended", StringComparison.OrdinalIgnoreCase) ? SelfTestKind.Extended
                            : typeStr.Contains("Short", StringComparison.OrdinalIgnoreCase) ? SelfTestKind.Short
                            : (SelfTestKind?)null;
                        var stStr = row.TryGetProperty("status", out var s) && s.TryGetProperty("string", out var ss) ? ss.GetString() ?? "" : "";
                        var stVal = row.TryGetProperty("status", out var s2) && s2.TryGetProperty("value", out var sv) && sv.TryGetInt32(out var v) ? v : -1;
                        var passedFlag = row.TryGetProperty("status", out var s3) && s3.TryGetProperty("passed", out var pf) && pf.ValueKind is JsonValueKind.True or JsonValueKind.False
                            ? pf.GetBoolean()
                            : (bool?)null;
                        var remPct = row.TryGetProperty("status", out var s4) && s4.TryGetProperty("remaining_percent", out var rp) && rp.TryGetInt32(out var r) ? r : 0;
                        long poh = row.TryGetProperty("lifetime_hours", out var lh) && lh.TryGetInt64(out var h) ? h : 0;
                        ulong? lba = row.TryGetProperty("lba_of_first_error", out var lbaEl) && lbaEl.TryGetUInt64(out var fl) ? fl : null;
                        log.Add(new SelfTestLogEntry(kind, kind == SelfTestKind.Short ? "Short" : kind == SelfTestKind.Extended ? "Extended" : typeStr,
                            MapAtaOutcome(stVal, stStr, passedFlag), remPct, poh, lba, StatusCode: stStr));
                    }
                }
            }

            return new SelfTestDriveState(disk, model, bus, protocol, unsupported, shortMins, extMins, running, percentDone,
                log.Take(SelfTestDecoder.MaxLogEntries).ToList(), execOutcome, ReadError: null);
        }
        catch (JsonException)
        {
            return new SelfTestDriveState(disk, model, bus, SelfTestProtocol.None, "Couldn't parse smartctl output.", null, null, null, null, [],
                ReadError: "Could not parse smartctl output.");
        }
    }

    private static SelfTestOutcome MapNvmeOutcome(int value, string text) => value switch
    {
        0 => SelfTestOutcome.Passed,
        1 => SelfTestOutcome.AbortedByHost,
        2 => SelfTestOutcome.InterruptedByReset,
        3 or 4 or 5 or 6 => SelfTestOutcome.AbortedOther,
        7 => SelfTestOutcome.FailedSegment,
        8 => SelfTestOutcome.FailedUnknownElement,
        _ when text.Contains("without error", StringComparison.OrdinalIgnoreCase) => SelfTestOutcome.Passed,
        _ when text.Contains("abort", StringComparison.OrdinalIgnoreCase) => SelfTestOutcome.AbortedByHost,
        _ when text.Contains("fail", StringComparison.OrdinalIgnoreCase) => SelfTestOutcome.FailedSegment,
        _ => SelfTestOutcome.Unknown,
    };

    private static SelfTestOutcome MapAtaOutcome(int value, string text, bool? passed)
    {
        if (text.Contains("in progress", StringComparison.OrdinalIgnoreCase) || (value >= 0 && (value >> 4) == 0xF))
            return SelfTestOutcome.InProgress;
        if (passed == true || value == 0 || text.Contains("without error", StringComparison.OrdinalIgnoreCase))
            return SelfTestOutcome.Passed;
        if (text.Contains("Aborted by host", StringComparison.OrdinalIgnoreCase))
            return SelfTestOutcome.AbortedByHost;
        if (text.Contains("Interrupted", StringComparison.OrdinalIgnoreCase))
            return SelfTestOutcome.InterruptedByReset;
        if (text.Contains("read failure", StringComparison.OrdinalIgnoreCase))
            return SelfTestOutcome.FailedRead;
        if (text.Contains("electrical", StringComparison.OrdinalIgnoreCase))
            return SelfTestOutcome.FailedElectrical;
        if (text.Contains("servo", StringComparison.OrdinalIgnoreCase))
            return SelfTestOutcome.FailedServo;
        if (text.Contains("handling", StringComparison.OrdinalIgnoreCase))
            return SelfTestOutcome.FailedHandlingDamage;
        if (passed == false || text.Contains("fail", StringComparison.OrdinalIgnoreCase))
            return SelfTestOutcome.FailedUnknownElement;
        return SelfTestOutcome.Unknown;
    }
}
