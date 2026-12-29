using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Maps allowlisted Windows and Linux command invocations passed to <see cref="GrpcElevatedCommandBridge.RunElevatedAsync"/>
/// onto their typed RPCs in <c>Protos/agent_control.proto</c>.
/// </summary>
internal static class GrpcElevatedToolRouter
{
    internal static async Task<(bool Handled, ProcessResult? Result, string? Error)> TryDispatchAsync(
        AgentControl.AgentControlClient client,
        string operationId,
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        Action<string>? outputLine,
        CancellationToken ct)
    {
        var leaf = Path.GetFileName(fileName?.Trim() ?? "").ToLowerInvariant();
        var args = arguments ?? [];
        var timeoutMs = OperationTimeouts.ToOptionalProtoTimeoutMs(timeout);

        // Unwrap Linux "env LC_ALL=C apt-get ..."
        if (leaf == "env" && args.Count >= 3 && args[0] == "LC_ALL=C" && args[1] == "apt-get")
        {
            leaf = "apt-get";
            args = args.Skip(2).ToArray();
        }

        switch (leaf)
        {
            case "ipconfig.exe":
            case "netsh.exe":
                if (TryMapNetworkTool(operationId, leaf, args, timeoutMs) is { } netReq)
                    return (true, ToProcessResult(await client.RunNetworkToolAsync(netReq, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, $"Unsupported {leaf} arguments.");

            case "powercfg.exe":
                if (TryMapHibernationSetting(operationId, args) is { } hiberReq)
                    return (true, ToProcessResult(await client.ApplySystemSettingAsync(hiberReq, cancellationToken: ct).ConfigureAwait(false), ct), null);
                if (TryMapPowerCfg(operationId, args, timeoutMs) is { } pwrReq)
                    return (true, ToProcessResult(await client.RunPowerCfgAsync(pwrReq, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported powercfg.exe arguments.");

            case "wevtutil.exe":
                if (TryMapEventLogQuery(operationId, args, timeoutMs) is { } evtReq)
                    return (true, ToProcessResult(await client.QueryEventLogAsync(evtReq, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported wevtutil.exe arguments.");

            case "pnputil.exe":
                if (TryMapPnpTool(operationId, args, timeoutMs) is { } pnpReq)
                    return (true, ToProcessResult(await client.RunPnpToolAsync(pnpReq, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported pnputil.exe arguments.");

            case "shutdown.exe":
            case "shutdown":
                if (TryMapShutdown(operationId, leaf, args) is { } shutdownReq)
                    return (true, ToProcessResult(await client.ManageShutdownAsync(shutdownReq, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, $"Unsupported {leaf} arguments.");

            case "tpmtool.exe":
                if (args.Count == 1 && args[0].Equals("getdeviceinformation", StringComparison.OrdinalIgnoreCase))
                    return (true, ToProcessResult(await client.GetSystemInfoToolAsync(WithTimeout(new SystemInfoToolRequest { OperationId = operationId, Tool = SystemInfoToolRequest.Types.Tool.TpmDeviceInfo }, timeoutMs), cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported tpmtool.exe arguments.");

            case "dsregcmd.exe":
                if (args.Count == 1 && args[0].Equals("/status", StringComparison.OrdinalIgnoreCase))
                    return (true, ToProcessResult(await client.GetSystemInfoToolAsync(WithTimeout(new SystemInfoToolRequest { OperationId = operationId, Tool = SystemInfoToolRequest.Types.Tool.DsregcmdStatus }, timeoutMs), cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported dsregcmd.exe arguments.");

            case "w32tm.exe":
                if (args.Count == 3 && args[0].Equals("/query", StringComparison.OrdinalIgnoreCase))
                    return (true, ToProcessResult(await client.GetSystemInfoToolAsync(WithTimeout(new SystemInfoToolRequest { OperationId = operationId, Tool = SystemInfoToolRequest.Types.Tool.W32TmQueryStatus }, timeoutMs), cancellationToken: ct).ConfigureAwait(false), ct), null);
                if (args.Count == 2 && args[0].Equals("/resync", StringComparison.OrdinalIgnoreCase) && args[1].Equals("/force", StringComparison.OrdinalIgnoreCase))
                    return (true, ToProcessResult(await client.SyncSystemTimeAsync(new SyncSystemTimeRequest { OperationId = operationId, Mode = SyncSystemTimeRequest.Types.Mode.ResyncNow }, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported w32tm.exe arguments.");

            case "cleanmgr.exe":
                {
                    var req = new DiskCleanupRequest
                    {
                        OperationId = operationId,
                        Profile = DiskCleanupRequest.Types.Profile.PreviousWindowsInstallations,
                    };
                    if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
                    using var call = client.RunDiskCleanup(req, cancellationToken: ct);
                    return (true, await DrainAsync(operationId, call.ResponseStream, outputLine, ct).ConfigureAwait(false), null);
                }

            case "systemctl":
                if (TryMapSystemctl(client, operationId, args, timeoutMs, outputLine, ct) is { } sysTask)
                    return (true, await sysTask.ConfigureAwait(false), null);
                return (false, null, "Unsupported systemctl arguments.");

            case "ufw":
                if (args is ["--force", "enable"])
                    return (true, ToProcessResult(await client.EnableFirewallAsync(new EnableFirewallRequest { OperationId = operationId }, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported ufw arguments.");

            case "apt-get":
            case "dnf":
            case "pacman":
            case "zypper":
            case "ubuntu-drivers":
                if (TryMapLinuxPackageAction(operationId, leaf, args, timeoutMs) is { } pkgReq)
                {
                    using var call = client.RunLinuxPackageAction(pkgReq, cancellationToken: ct);
                    return (true, await DrainAsync(operationId, call.ResponseStream, outputLine, ct).ConfigureAwait(false), null);
                }
                return (false, null, $"Unsupported {leaf} arguments.");

            case "smartctl":
                if (TryMapSmartCtl(operationId, args, timeoutMs) is { } smartReq)
                    return (true, ToProcessResult(await client.RunSmartCtlAsync(smartReq, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported smartctl arguments.");

            case "dd":
                if (TryMapSurfaceSample(operationId, args, timeoutMs) is { } ddReq)
                    return (true, ToProcessResult(await client.SampleBlockDeviceSurfaceAsync(ddReq, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported dd arguments.");

            case "fwupdmgr":
                if (args is ["refresh"])
                    return (true, ToProcessResult(await client.RefreshFirmwareCatalogAsync(new RefreshFirmwareCatalogRequest { OperationId = operationId }, cancellationToken: ct).ConfigureAwait(false), ct), null);
                if (args.Count >= 1 && args[0] == "update")
                {
                    var req = new InstallFirmwareRequest
                    {
                        OperationId = operationId,
                        LinuxFwupd = new LinuxFwupdUpdate(),
                    };
                    var fwTimeout = OperationTimeouts.ToOptionalProtoTimeoutMs(timeout, OperationTimeouts.MaxFirmwareTimeoutMs);
                    if (fwTimeout.HasValue) req.TimeoutMs = fwTimeout.Value;
                    using var call = client.InstallFirmware(req, cancellationToken: ct);
                    return (true, await DrainAsync(operationId, call.ResponseStream, outputLine, ct).ConfigureAwait(false), null);
                }
                return (false, null, "Unsupported fwupdmgr arguments.");

            case "timedatectl":
                if (args is ["set-ntp", "true"])
                    return (true, ToProcessResult(await client.SyncSystemTimeAsync(new SyncSystemTimeRequest { OperationId = operationId, Mode = SyncSystemTimeRequest.Types.Mode.EnableNtp }, cancellationToken: ct).ConfigureAwait(false), ct), null);
                return (false, null, "Unsupported timedatectl arguments.");

            default:
                return (false, null, $"Unsupported elevated command '{fileName}'.");
        }
    }

    internal static SystemSettingRequest? TryMapHibernationSetting(string operationId, IReadOnlyList<string> args)
    {
        if (args.Count == 3
            && args[0].Equals("/h", StringComparison.OrdinalIgnoreCase)
            && args[1].Equals("/type", StringComparison.OrdinalIgnoreCase))
        {
            if (args[2].Equals("full", StringComparison.OrdinalIgnoreCase))
                return new SystemSettingRequest { OperationId = operationId, HibernationFileType = HibernationFileType.Full };
            if (args[2].Equals("reduced", StringComparison.OrdinalIgnoreCase))
                return new SystemSettingRequest { OperationId = operationId, HibernationFileType = HibernationFileType.Reduced };
        }
        return null;
    }

    internal static NetworkToolRequest? TryMapNetworkTool(string operationId, string leaf, IReadOnlyList<string> args, int? timeoutMs)
    {
        NetworkToolRequest.Types.Action action;
        if (leaf == "ipconfig.exe" && args.Count == 1 && args[0].Equals("/flushdns", StringComparison.OrdinalIgnoreCase))
            action = NetworkToolRequest.Types.Action.IpconfigFlushDns;
        else if (leaf == "ipconfig.exe" && args.Count == 1 && args[0].Equals("/renew", StringComparison.OrdinalIgnoreCase))
            action = NetworkToolRequest.Types.Action.IpconfigRenew;
        else if (leaf == "netsh.exe" && args.Count == 3
            && args[0].Equals("wlan", StringComparison.OrdinalIgnoreCase)
            && args[1].Equals("show", StringComparison.OrdinalIgnoreCase)
            && args[2].Equals("interfaces", StringComparison.OrdinalIgnoreCase))
            action = NetworkToolRequest.Types.Action.NetshWlanInterfaces;
        else
            return null;

        var req = new NetworkToolRequest { OperationId = operationId, Action = action };
        if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
        return req;
    }

    internal static PowerCfgRequest? TryMapPowerCfg(string operationId, IReadOnlyList<string> args, int? timeoutMs)
    {
        var req = new PowerCfgRequest { OperationId = operationId };
        if (args.Count == 1)
        {
            req.Read = args[0].ToLowerInvariant() switch
            {
                "/getactivescheme" => PowerCfgRead.ActiveScheme,
                "/a" => PowerCfgRead.SleepStates,
                "/requests" => PowerCfgRead.Requests,
                "/waketimers" => PowerCfgRead.WakeTimers,
                "/lastwake" => PowerCfgRead.LastWake,
                _ => PowerCfgRead.Unspecified,
            };
            if (req.Read == PowerCfgRead.Unspecified)
                return null;
        }
        else if (args.Count == 2)
        {
            if (args[0].Equals("/devicequery", StringComparison.OrdinalIgnoreCase) && args[1].Equals("wake_armed", StringComparison.OrdinalIgnoreCase))
                req.Read = PowerCfgRead.WakeArmedDevices;
            else if (args[0].Equals("/setactive", StringComparison.OrdinalIgnoreCase))
                req.SetActiveSchemeGuid = args[1];
            else if (args[0].Equals("/devicedisablewake", StringComparison.OrdinalIgnoreCase))
                req.DisableDeviceWake = args[1];
            else if (args[0].Equals("/deviceenablewake", StringComparison.OrdinalIgnoreCase))
                req.EnableDeviceWake = args[1];
            else
                return null;
        }
        else
        {
            return null;
        }

        if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
        return req;
    }

    internal static EventLogQueryRequest? TryMapEventLogQuery(string operationId, IReadOnlyList<string> args, int? timeoutMs)
    {
        if (args.Count < 2 || !args[0].Equals("qe", StringComparison.OrdinalIgnoreCase))
            return null;

        var req = new EventLogQueryRequest { OperationId = operationId, Channel = args[1] };
        for (var i = 2; i < args.Count; i++)
        {
            var colon = args[i].IndexOf(':');
            if (colon < 0) return null;
            var key = args[i][..colon].ToLowerInvariant();
            var value = args[i][(colon + 1)..];
            switch (key)
            {
                case "/q": req.XpathQuery = value; break;
                case "/c":
                    if (!int.TryParse(value, out var count)) return null;
                    req.MaxEvents = count;
                    break;
                case "/rd":
                    if (!bool.TryParse(value, out var rd)) return null;
                    req.ReverseDirection = rd;
                    break;
                case "/f":
                    req.Format = value.ToLowerInvariant() switch
                    {
                        "renderedxml" => EventLogQueryRequest.Types.Format.RenderedXml,
                        "xml" => EventLogQueryRequest.Types.Format.Xml,
                        "text" => EventLogQueryRequest.Types.Format.Text,
                        _ => EventLogQueryRequest.Types.Format.Unspecified,
                    };
                    if (req.Format == EventLogQueryRequest.Types.Format.Unspecified) return null;
                    break;
                default:
                    return null;
            }
        }

        if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
        return req;
    }

    internal static PnpToolRequest? TryMapPnpTool(string operationId, IReadOnlyList<string> args, int? timeoutMs)
    {
        var req = new PnpToolRequest { OperationId = operationId };
        if (args.Count == 1 && args[0].Equals("/scan-devices", StringComparison.OrdinalIgnoreCase))
            req.ScanDevices = new Empty();
        else if (args.Count == 1 && args[0].Equals("/enum-drivers", StringComparison.OrdinalIgnoreCase))
            req.EnumDrivers = new Empty();
        else if (args.Count == 2 && args[0].Equals("/restart-device", StringComparison.OrdinalIgnoreCase))
            req.RestartDeviceInstanceId = args[1];
        else if (args.Count == 2 && args[0].Equals("/enable-device", StringComparison.OrdinalIgnoreCase))
            req.EnableDeviceInstanceId = args[1];
        else
            return null;

        if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
        return req;
    }

    internal static ShutdownRequest? TryMapShutdown(string operationId, string leaf, IReadOnlyList<string> args)
    {
        if (args.Count == 0) return null;
        var first = args[0].Trim();
        var req = new ShutdownRequest { OperationId = operationId };

        if (first is "/a" or "-a" or "-c")
        {
            req.Abort = new Empty();
            return req;
        }

        if (leaf == "shutdown.exe" && first is "/r" or "/g" or "-r" or "-g")
        {
            var spec = new RestartSpec { ReopenApps = first is "/g" or "-g", DelaySeconds = 30 /* shutdown.exe's own when there is no /t */ };
            for (var i = 1; i < args.Count; i += 2)
            {
                if (i + 1 >= args.Count) return null;
                var opt = args[i].Trim();
                var val = args[i + 1];
                if (opt is "/t" or "-t" && int.TryParse(val, out var sec))
                    spec.DelaySeconds = sec;
                else if (opt is "/c" or "-c")
                    spec.Message = val;
                else
                    return null;
            }
            req.Restart = spec;
            return req;
        }

        if (leaf == "shutdown" && first == "-r" && args.Count is 2 or 3)
        {
            var when = args[1];
            var delaySeconds = when == "now"
                ? 0
                : when.StartsWith('+') && int.TryParse(when[1..], out var mins) ? mins * 60 : -1;
            if (delaySeconds < 0) return null;
            var spec = new RestartSpec { DelaySeconds = delaySeconds };
            if (args.Count == 3) spec.Message = args[2];
            req.Restart = spec;
            return req;
        }

        return null;
    }

    private static Task<ProcessResult>? TryMapSystemctl(
        AgentControl.AgentControlClient client,
        string operationId,
        IReadOnlyList<string> args,
        int? timeoutMs,
        Action<string>? outputLine,
        CancellationToken ct)
    {
        if (args is ["reboot", "--firmware-setup"])
            return UnaryAsync(client.ManageShutdownAsync(new ShutdownRequest { OperationId = operationId, RestartToFirmwareSetup = new Empty() }, cancellationToken: ct), ct);

        if (args is ["enable", "--now", "dnf-automatic.timer"])
        {
            var req = new LinuxPackageActionRequest
            {
                OperationId = operationId,
                Action = LinuxPackageActionRequest.Types.Action.EnableDnfAutomaticTimer,
            };
            if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
            return StreamAsync(operationId, client.RunLinuxPackageAction(req, cancellationToken: ct), outputLine, ct);
        }

        if (args is ["is-active", "--", var asked])
            return ServiceStateAsync(client, asked, ct);

        if (args is [var verb, "--", var unit])
        {
            var action = verb switch
            {
                "restart" => ServiceStateAction.Restart,
                "reset-failed" => ServiceStateAction.ResetFailed,
                "reload-or-restart" => ServiceStateAction.ReloadOrRestart,
                _ => ServiceStateAction.Unspecified,
            };
            if (action != ServiceStateAction.Unspecified)
            {
                return UnaryAsync(client.ManageServiceAsync(new ManageServiceRequest
                {
                    OperationId = operationId,
                    ServiceName = unit,
                    State = action,
                }, cancellationToken: ct), ct);
            }
        }

        return null;
    }

    /// <summary>As <c>systemctl is-active</c> answers: the state on its own line, and exit code 3 when the unit isn't active.</summary>
    private static async Task<ProcessResult> ServiceStateAsync(AgentControl.AgentControlClient client, string unit, CancellationToken ct)
    {
        var state = await client.GetServiceStateAsync(new ServiceStateRequest { ServiceName = unit }, cancellationToken: ct).ConfigureAwait(false);
        return new ProcessResult(state.Active ? 0 : 3, state.State, "");
    }

    internal static LinuxPackageActionRequest? TryMapLinuxPackageAction(
        string operationId,
        string leaf,
        IReadOnlyList<string> args,
        int? timeoutMs)
    {
        var req = new LinuxPackageActionRequest { OperationId = operationId };
        switch (leaf)
        {
            case "apt-get" when args is ["update"]:
                req.Action = LinuxPackageActionRequest.Types.Action.AptUpdate;
                break;
            case "apt-get" when args.Contains("--fix-missing", StringComparer.Ordinal):
                req.Action = LinuxPackageActionRequest.Types.Action.AptUpgradeFixMissing;
                break;
            case "apt-get" when args.Count > 0 && args[^1] == "upgrade":
                req.Action = LinuxPackageActionRequest.Types.Action.AptUpgrade;
                break;
            case "apt-get" when args is ["install", "-y", var pkg]:
                req.Action = LinuxPackageActionRequest.Types.Action.InstallAllowlistedPackage;
                req.PackageManager = LinuxPackageActionRequest.Types.PackageManager.Apt;
                req.Package = MapLinuxPackage(pkg);
                if (req.Package == LinuxPackageActionRequest.Types.Package.Unspecified) return null;
                break;
            case "dnf" when args is ["-y", "upgrade"]:
                req.Action = LinuxPackageActionRequest.Types.Action.DnfUpgrade;
                break;
            case "dnf" when args is ["install", "-y", var pkg]:
                req.Action = LinuxPackageActionRequest.Types.Action.InstallAllowlistedPackage;
                req.PackageManager = LinuxPackageActionRequest.Types.PackageManager.Dnf;
                req.Package = MapLinuxPackage(pkg);
                if (req.Package == LinuxPackageActionRequest.Types.Package.Unspecified) return null;
                break;
            case "pacman" when args is ["-S", "--noconfirm", var pkg]:
                req.Action = LinuxPackageActionRequest.Types.Action.InstallAllowlistedPackage;
                req.PackageManager = LinuxPackageActionRequest.Types.PackageManager.Pacman;
                req.Package = MapLinuxPackage(pkg);
                if (req.Package == LinuxPackageActionRequest.Types.Package.Unspecified) return null;
                break;
            case "zypper" when args is ["--non-interactive", "install", var pkg]:
                req.Action = LinuxPackageActionRequest.Types.Action.InstallAllowlistedPackage;
                req.PackageManager = LinuxPackageActionRequest.Types.PackageManager.Zypper;
                req.Package = MapLinuxPackage(pkg);
                if (req.Package == LinuxPackageActionRequest.Types.Package.Unspecified) return null;
                break;
            case "ubuntu-drivers" when args is ["install"]:
                req.Action = LinuxPackageActionRequest.Types.Action.UbuntuDriversInstall;
                break;
            case "ubuntu-drivers" when args is ["autoinstall"]:
                req.Action = LinuxPackageActionRequest.Types.Action.UbuntuDriversAutoinstall;
                break;
            default:
                return null;
        }

        if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
        return req;
    }

    internal static SmartCtlRequest? TryMapSmartCtl(string operationId, IReadOnlyList<string> args, int? timeoutMs)
    {
        var (action, device) = args switch
        {
            ["-i", "-H", "-l", "selftest", "-j", var d] => (SmartCtlRequest.Types.Action.QueryHealth, d),
            ["-i", "-H", "-c", "-l", "selftest", "-j", var d] => (SmartCtlRequest.Types.Action.QueryHealthWithCaps, d),
            ["-t", "short", "-j", var d] => (SmartCtlRequest.Types.Action.StartShortTest, d),
            ["-t", "long", "-j", var d] => (SmartCtlRequest.Types.Action.StartLongTest, d),
            ["-X", "-j", var d] => (SmartCtlRequest.Types.Action.AbortTest, d),
            _ => (SmartCtlRequest.Types.Action.Unspecified, ""),
        };
        if (action == SmartCtlRequest.Types.Action.Unspecified) return null;

        var req = new SmartCtlRequest { OperationId = operationId, Action = action, DevicePath = device };
        if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
        return req;
    }

    internal static SurfaceSampleRequest? TryMapSurfaceSample(string operationId, IReadOnlyList<string> args, int? timeoutMs)
    {
        string? ifArg = null;
        string? bsArg = null;
        string? skipArg = null;
        var skipCountsBlocks = false; // dd counts skip= in blocks unless iflag=skip_bytes says bytes

        if (args is [var a0, "of=/dev/null", var a2, "count=1", var a4])
        {
            ifArg = a0; bsArg = a2; skipArg = a4; skipCountsBlocks = true;
        }
        else if (args is [var b0, "of=/dev/null", var b2, "count=1", var b4, "iflag=skip_bytes"])
        {
            ifArg = b0; bsArg = b2; skipArg = b4;
        }
        else
        {
            return null;
        }

        if (!ifArg.StartsWith("if=", StringComparison.Ordinal)
            || !bsArg.StartsWith("bs=", StringComparison.Ordinal)
            || !skipArg.StartsWith("skip=", StringComparison.Ordinal)
            || !int.TryParse(bsArg[3..], out var bs)
            || !long.TryParse(skipArg[5..], out var skip)
            || bs <= 0 || skip < 0 || (skipCountsBlocks && skip > long.MaxValue / bs))
            return null;

        var req = new SurfaceSampleRequest
        {
            OperationId = operationId,
            DevicePath = ifArg[3..],
            BlockSizeBytes = bs,
            SkipBytes = skipCountsBlocks ? skip * bs : skip,
        };
        if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
        return req;
    }

    private static LinuxPackageActionRequest.Types.Package MapLinuxPackage(string pkg) => pkg switch
    {
        "linux-firmware" => LinuxPackageActionRequest.Types.Package.LinuxFirmware,
        "unattended-upgrades" => LinuxPackageActionRequest.Types.Package.UnattendedUpgrades,
        "dnf-automatic" => LinuxPackageActionRequest.Types.Package.DnfAutomatic,
        "smartmontools" => LinuxPackageActionRequest.Types.Package.Smartmontools,
        "ffmpeg" => LinuxPackageActionRequest.Types.Package.Ffmpeg,
        _ => LinuxPackageActionRequest.Types.Package.Unspecified,
    };

    private static SystemInfoToolRequest WithTimeout(SystemInfoToolRequest req, int? timeoutMs)
    {
        if (timeoutMs.HasValue) req.TimeoutMs = timeoutMs.Value;
        return req;
    }

    private static async Task<ProcessResult> UnaryAsync(AsyncUnaryCall<OperationOutcome> call, CancellationToken ct)
        => ToProcessResult(await call.ConfigureAwait(false), ct);

    private static async Task<ProcessResult> StreamAsync(
        string operationId,
        AsyncServerStreamingCall<OperationUpdate> call,
        Action<string>? outputLine,
        CancellationToken ct)
    {
        using (call)
            return await DrainAsync(operationId, call.ResponseStream, outputLine, ct).ConfigureAwait(false);
    }

    private static async Task<ProcessResult> DrainAsync(
        string operationId,
        IAsyncStreamReader<OperationUpdate> stream,
        Action<string>? outputLine,
        CancellationToken ct)
    {
        var cursor = new WatchOperationCursor(operationId);
        var stdout = new List<string>();
        await foreach (var update in stream.ReadAllAsync(ct).ConfigureAwait(false))
        {
            if (!cursor.Apply(update))
                continue;
            if (!string.IsNullOrEmpty(update.OutputLine))
            {
                stdout.Add(update.OutputLine);
                outputLine?.Invoke(update.OutputLine);
            }
        }

        var mapped = OperationOutcomeMapper.FromOutcome(cursor.Outcome, ct);
        var combinedStdOut = stdout.Count > 0 ? string.Join(Environment.NewLine, stdout) : mapped.StdOut;
        var stdErr = !string.IsNullOrEmpty(mapped.StdErr) ? mapped.StdErr : (mapped.Ok ? "" : mapped.Error);
        return new ProcessResult(
            ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
            StdOut: combinedStdOut,
            StdErr: stdErr,
            TimedOut: mapped.ErrorKind == BridgeErrorKind.OperationTimedOut);
    }

    private static ProcessResult ToProcessResult(OperationOutcome outcome, CancellationToken ct)
    {
        var mapped = OperationOutcomeMapper.FromOutcome(outcome, ct);
        var stdErr = !string.IsNullOrEmpty(mapped.StdErr) ? mapped.StdErr : (mapped.Ok ? "" : mapped.Error);
        return new ProcessResult(
            ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
            StdOut: mapped.StdOut,
            StdErr: stdErr,
            TimedOut: mapped.ErrorKind == BridgeErrorKind.OperationTimedOut);
    }
}
