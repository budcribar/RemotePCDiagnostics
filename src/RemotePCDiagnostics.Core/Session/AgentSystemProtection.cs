using System.Globalization;
using System.Management;
using System.Runtime.Versioning;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// Windows System Protection / System Restore operations carried out by the Agent via WMI (<c>root\default:SystemRestore</c>),
/// behind <see cref="IHost"/> so <see cref="WindowsHost"/> is explicitly guarded with <see cref="Simulation.HardwareAccessAttribute"/>
/// and the orchestration logic can be unit-tested without touching Windows.
/// </summary>
public static class AgentSystemProtection
{
    public readonly record struct RestorePointSummary(int Count, uint LatestSequenceNumber);

    public interface IHost
    {
        uint Enable(string driveRoot);
        uint Disable(string driveRoot);
        uint CreateRestorePoint(string description, uint restorePointType, uint eventType);
        RestorePointSummary ReadRestorePoints();
    }

    public static ProcessResult Run(SystemProtectionAction action, IHost host)
    {
        var driveRoot = $"{action.DriveLetter}:\\";

        if (action.Verb is "enable" or "disable")
        {
            var code = action.Verb == "enable" ? host.Enable(driveRoot) : host.Disable(driveRoot);
            if (code == 0)
                return WindowsAgentNativeOps.Ok(new { Drive = $"{action.DriveLetter}:", Enabled = action.Verb == "enable" });
            return WindowsAgentNativeOps.Failed(ErrorMessage(action.Verb, action.DriveLetter, code));
        }

        if (action.Verb == "checkpoint")
        {
            var before = host.ReadRestorePoints();
            var code = host.CreateRestorePoint("Remote PC Diagnostics", restorePointType: 12u, eventType: 100u);
            if (code == 0)
            {
                var after = host.ReadRestorePoints();
                var created = after.LatestSequenceNumber > before.LatestSequenceNumber || after.Count > before.Count;
                return WindowsAgentNativeOps.Ok(new { Created = created, Count = after.Count, LatestSequenceNumber = after.LatestSequenceNumber });
            }
            return WindowsAgentNativeOps.Failed(ErrorMessage("checkpoint", action.DriveLetter, code));
        }

        return WindowsAgentNativeOps.Failed($"Unsupported System Protection verb '{action.Verb}'.");
    }

    internal static string ErrorMessage(string verb, string driveLetter, uint code) => code switch
    {
        5 => "Administrator rights are required to change System Protection.",
        1058 => "System Protection or Volume Shadow Copy service is disabled.",
        1260 => "System Protection is blocked by an organization policy.",
        _ => verb switch
        {
            "enable" => $"Windows couldn't turn on System Protection on {driveLetter}: (error {code}).",
            "disable" => $"Windows couldn't turn off System Protection on {driveLetter}: (error {code}).",
            _ => $"Windows couldn't create a restore point (error {code}).",
        },
    };

    /// <summary>The Agent's host: <c>root\default:SystemRestore</c> WMI methods, with administrator rights.</summary>
    [SupportedOSPlatform("windows")]
    [Simulation.HardwareAccess]
    public sealed class WindowsHost : IHost
    {
        private static ManagementScope ConnectScope()
        {
            var scope = new ManagementScope(@"\\.\root\default");
            scope.Connect();
            return scope;
        }

        public uint Enable(string driveRoot) => InvokeDriveMethod("Enable", driveRoot);

        public uint Disable(string driveRoot) => InvokeDriveMethod("Disable", driveRoot);

        public uint CreateRestorePoint(string description, uint restorePointType, uint eventType)
        {
            var scope = ConnectScope();
            using var sr = new ManagementClass(scope, new ManagementPath("SystemRestore"), null);
            using var input = sr.GetMethodParameters("CreateRestorePoint");
            input["Description"] = description;
            input["RestorePointType"] = restorePointType; // MODIFY_SETTINGS
            input["EventType"] = eventType;               // BEGIN_SYSTEM_CHANGE
            using var output = sr.InvokeMethod("CreateRestorePoint", input, null);
            return Convert.ToUInt32(output?["ReturnValue"] ?? 1u, CultureInfo.InvariantCulture);
        }

        public RestorePointSummary ReadRestorePoints()
        {
            try
            {
                var scope = ConnectScope();
                using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT SequenceNumber FROM SystemRestore"));
                using var results = searcher.Get();
                var count = 0;
                uint latest = 0;
                foreach (ManagementBaseObject obj in results)
                {
                    using (obj)
                    {
                        count++;
                        if (obj["SequenceNumber"] is { } raw)
                        {
                            var seq = Convert.ToUInt32(raw, CultureInfo.InvariantCulture);
                            if (seq > latest) latest = seq;
                        }
                    }
                }
                return new(count, latest);
            }
            catch
            {
                return default;
            }
        }

        private static uint InvokeDriveMethod(string method, string driveRoot)
        {
            var scope = ConnectScope();
            using var sr = new ManagementClass(scope, new ManagementPath("SystemRestore"), null);
            using var input = sr.GetMethodParameters(method);
            input["Drive"] = driveRoot;
            using var output = sr.InvokeMethod(method, input, null);
            return Convert.ToUInt32(output?["ReturnValue"] ?? 1u, CultureInfo.InvariantCulture);
        }
    }
}
