using System.Globalization;
using System.Management;
using System.Runtime.Versioning;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>What the Agent read about one drive's restore point (shadow copy) storage: the most it may use
/// (<see cref="ShadowStorageSize.Unbounded"/> for no limit), what it uses now, and the drive's size, all in bytes.</summary>
public sealed record ShadowStorageInfo(ulong MaxBytes, ulong UsedBytes, ulong CapacityBytes);

/// <summary>The Agent's answer for <see cref="AgentScripts.ShadowStorage"/> (JSON on its standard output).</summary>
/// <param name="Found">False when the drive keeps no restore point storage (System Protection is off).</param>
/// <param name="BeforeBytes">The limit before the change (or now, for "read").</param>
/// <param name="AfterBytes">The limit after the change; the same as <paramref name="BeforeBytes"/> when nothing changed.</param>
public sealed record ShadowStorageAnswer(string Drive, bool Found, ulong BeforeBytes, ulong AfterBytes, ulong UsedBytes, ulong CapacityBytes, bool Changed);

/// <summary>
/// How much room restore points get. Windows logs Volsnap 36 ("could not grow due to a user imposed limit") and often Volsnap 25
/// ("could not grow in time") when the limit is small, then deletes every restore point on the drive. The fix raises the limit to
/// <see cref="TargetPercent"/> of the drive, never lowers it.
/// </summary>
public static class ShadowStorageSize
{
    public const int TargetPercent = 10;
    /// <summary>The smallest limit Windows accepts (vssadmin: 320 MB); an undo never sets less.</summary>
    public const ulong MinimumBytes = 320UL * 1024 * 1024;
    /// <summary>
    /// A limit of at least this many bytes is never tight, whatever its share of the drive: Windows caps its own default at about 50 GB,
    /// which is under 2% of a very large drive.
    /// </summary>
    public const ulong ComfortableBytes = 15UL * 1024 * 1024 * 1024;
    /// <summary>Windows' value for "no limit".</summary>
    public const ulong Unbounded = ulong.MaxValue;

    public static ulong TargetBytes(ulong capacityBytes) => Math.Max(MinimumBytes, capacityBytes / 100 * TargetPercent);

    /// <summary>True when the limit is already at least the target (or unbounded): growing changes nothing.</summary>
    public static bool AlreadyLargeEnough(ShadowStorageInfo info) => info.MaxBytes >= TargetBytes(info.CapacityBytes);

    /// <summary>
    /// True when the limit is small enough to warn about before Windows has thrown any restore point away: below Windows' own default of 2%
    /// of the drive (1.9% here, so rounding never flags the default itself) and under <see cref="ComfortableBytes"/>. A limit at the default
    /// that turns out too small is reported from the event log instead (Volsnap 25/35/36).
    /// </summary>
    public static bool IsTight(ShadowStorageInfo info) =>
        info.MaxBytes < Math.Min(ComfortableBytes, info.CapacityBytes / 1000 * 19);

    /// <summary>The limit as a person reads it: "5.7 GB (3% of the drive)", or "no limit".</summary>
    public static string Describe(ulong maxBytes, ulong capacityBytes) =>
        maxBytes == Unbounded ? "no limit"
        : capacityBytes == 0 ? HardwareInventory.FormatBytes((long)Math.Min(maxBytes, long.MaxValue))
        : $"{HardwareInventory.FormatBytes((long)Math.Min(maxBytes, long.MaxValue))} ({Math.Round(maxBytes * 100.0 / capacityBytes):0}% of the drive)";
}

/// <summary>
/// Restore point (shadow copy) storage operations carried out by the Agent: reads the limit through WMI (<c>Win32_ShadowStorage</c>) and
/// sets it with <c>vssadmin resize shadowstorage</c>, both of which need administrator rights. Behind <see cref="IHost"/> so the
/// decisions are unit-tested without Windows.
/// </summary>
public static class AgentShadowStorage
{
    public interface IHost
    {
        /// <summary>The drive's storage, or null when it has none (System Protection off).</summary>
        ShadowStorageInfo? Read(string driveLetter);
        /// <summary>Sets the limit; null on success, else why it failed.</summary>
        string? SetMax(string driveLetter, ulong maxBytes);
    }

    public static ProcessResult Run(ShadowStorageAction action, IHost host)
    {
        var drive = action.DriveLetter;
        var info = host.Read(drive);
        if (info is null)
        {
            return action.Verb == "read"
                ? WindowsAgentNativeOps.Ok(new ShadowStorageAnswer($"{drive}:", false, 0, 0, 0, 0, false))
                : WindowsAgentNativeOps.Failed($"System Protection is off on {drive}:, so Windows keeps no restore points there to make room for.");
        }

        ulong target;
        switch (action.Verb)
        {
            case "read":
                return WindowsAgentNativeOps.Ok(Answer(drive, info, info.MaxBytes, false));
            case "grow":
                if (ShadowStorageSize.AlreadyLargeEnough(info)) return WindowsAgentNativeOps.Ok(Answer(drive, info, info.MaxBytes, false));
                target = ShadowStorageSize.TargetBytes(info.CapacityBytes);
                break;
            case "set":
                if (action.Bytes is not { } b || b < ShadowStorageSize.MinimumBytes) return WindowsAgentNativeOps.Failed("That isn't a size Windows accepts for restore points.");
                target = b;
                if (target == info.MaxBytes) return WindowsAgentNativeOps.Ok(Answer(drive, info, info.MaxBytes, false));
                break;
            default:
                return WindowsAgentNativeOps.Failed($"Unsupported shadow storage verb '{action.Verb}'.");
        }

        return host.SetMax(drive, target) is { } why
            ? WindowsAgentNativeOps.Failed(why)
            : WindowsAgentNativeOps.Ok(Answer(drive, info, target, true));
    }

    private static ShadowStorageAnswer Answer(string drive, ShadowStorageInfo info, ulong after, bool changed) =>
        new($"{drive}:", true, info.MaxBytes, after, info.UsedBytes, info.CapacityBytes, changed);

    /// <summary>The Agent's host: WMI <c>Win32_Volume</c> / <c>Win32_ShadowStorage</c> and <c>vssadmin.exe</c>, with administrator rights.</summary>
    [SupportedOSPlatform("windows")]
    [Simulation.HardwareAccess]
    public sealed class WindowsHost : IHost
    {
        public ShadowStorageInfo? Read(string driveLetter)
        {
            var scope = new ManagementScope(@"\\.\root\cimv2");
            scope.Connect();
            string? deviceId = null;
            ulong capacity = 0;
            using (var volumes = new ManagementObjectSearcher(scope, new ObjectQuery($"SELECT DeviceID, Capacity FROM Win32_Volume WHERE DriveLetter = '{driveLetter}:'")))
            using (var found = volumes.Get())
            {
                foreach (ManagementObject v in found)
                {
                    using (v)
                    {
                        deviceId = v["DeviceID"] as string;
                        capacity = Convert.ToUInt64(v["Capacity"] ?? 0UL, CultureInfo.InvariantCulture);
                    }
                }
            }
            if (deviceId is null) return null;

            using var storages = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM Win32_ShadowStorage"));
            using var all = storages.Get();
            foreach (ManagementObject s in all)
            {
                using (s)
                {
                    if (s["Volume"] is not string volumePath) continue;
                    using var volume = new ManagementObject(scope, new ManagementPath(volumePath), null);
                    volume.Get();
                    if (!string.Equals(volume["DeviceID"] as string, deviceId, StringComparison.OrdinalIgnoreCase)) continue;
                    return new(Convert.ToUInt64(s["MaxSpace"] ?? 0UL, CultureInfo.InvariantCulture),
                        Convert.ToUInt64(s["UsedSpace"] ?? 0UL, CultureInfo.InvariantCulture), capacity);
                }
            }
            return null;
        }

        public string? SetMax(string driveLetter, ulong maxBytes)
        {
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "vssadmin.exe"))
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                psi.ArgumentList.Add("resize");
                psi.ArgumentList.Add("shadowstorage");
                psi.ArgumentList.Add($"/For={driveLetter}:");
                psi.ArgumentList.Add($"/On={driveLetter}:");
                // No suffix = bytes (vssadmin's own rule); UNBOUNDED for no limit.
                psi.ArgumentList.Add("/MaxSize=" + (maxBytes == ShadowStorageSize.Unbounded ? "UNBOUNDED" : maxBytes.ToString(CultureInfo.InvariantCulture)));
                using var p = System.Diagnostics.Process.Start(psi);
                if (p is null) return "vssadmin didn't start.";
                var stdout = p.StandardOutput.ReadToEndAsync();
                var stderr = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(60_000))
                {
                    try { p.Kill(); } catch { }
                    return "vssadmin didn't finish in time.";
                }
                if (p.ExitCode == 0) return null;
                var said = (stdout.Result + "\n" + stderr.Result).Trim();
                var line = said.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.Length > 0);
                return $"Windows couldn't change the restore point storage on {driveLetter}: ({line ?? $"vssadmin exit code {p.ExitCode}"}).";
            }
            catch (Exception ex) { return ex.Message; }
        }
    }
}
