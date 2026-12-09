using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>Reads a device's hardware IDs and force-installs an INF onto the devices that have one of them (runs in the elevated Agent).</summary>
public interface IDeviceDriverForcer
{
    /// <summary>The device's hardware IDs, most specific first. Empty when the device isn't present or can't be read.</summary>
    IReadOnlyList<string> HardwareIds(string deviceInstanceId);

    /// <summary>Installs the driver in <paramref name="infPath"/> on every device with <paramref name="hardwareId"/>, even when it is the
    /// same version as (or older than) the driver they have. Returns 0 on success, otherwise the Win32 error code.</summary>
    int ForceInstall(string hardwareId, string infPath, out bool rebootRequired);

    /// <summary>The device's Device Manager problem code: 0 when it works, null when it isn't present (or is still being set up).</summary>
    int? ProblemCode(string deviceInstanceId);

    /// <summary>The device's currently installed published INF name (e.g. <c>oem101.inf</c>), or null when none or unreadable.</summary>
    string? CurrentDriverInf(string deviceInstanceId) => null;

    /// <summary>Present device instance IDs currently using <paramref name="publishedInf"/> (e.g. <c>oem101.inf</c>), or null when unreadable.</summary>
    IReadOnlyList<string>? DevicesUsingDriverInf(string publishedInf) => null;
}

/// <summary>
/// <see cref="IDeviceDriverForcer"/> on Windows: cfgmgr32 for the hardware IDs and newdev's
/// <c>UpdateDriverForPlugAndPlayDevices</c> with <c>INSTALLFLAG_FORCE</c> (what <c>devcon update</c> does). Only the Agent's
/// native driver install reaches it, and the simulated Agent never runs that.
/// </summary>
[Simulation.HardwareAccess]
[SupportedOSPlatform("windows")]
public sealed class WindowsDeviceDriverForcer : IDeviceDriverForcer
{
    public static readonly WindowsDeviceDriverForcer Instance = new();

    private const uint CrSuccess = 0;
    private const uint CrBufferSmall = 0x1A;
    private const uint CmLocateDevNodeNormal = 0;
    private const uint CmDrpHardwareId = 0x2;
    private const uint CmDrpCompatibleIds = 0x3;
    private const uint InstallFlagForce = 0x1;
    private const uint DnHasProblem = 0x400;
    private const uint DnStarted = 0x8;
    private const uint InstallFlagNonInteractive = 0x4;

    // DEVPKEY_Device_DriverInfPath = {a8b865dd-2e3d-4094-ad97-e593a70c75d6}, 5
    private static readonly DevPropKey DevpkeyDeviceDriverInfPath = new(new Guid("a8b865dd-2e3d-4094-ad97-e593a70c75d6"), 5);

    public IReadOnlyList<string> HardwareIds(string deviceInstanceId)
    {
        try
        {
            if (CM_Locate_DevNodeW(out var devInst, deviceInstanceId, CmLocateDevNodeNormal) != CrSuccess)
                return [];
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var id in ReadMultiSzProperty(devInst, CmDrpHardwareId))
                if (seen.Add(id)) result.Add(id);
            foreach (var id in ReadMultiSzProperty(devInst, CmDrpCompatibleIds))
                if (seen.Add(id)) result.Add(id);
            return result;
        }
        catch
        {
            return [];
        }
    }

    private static string[] ReadMultiSzProperty(uint devInst, uint property)
    {
        uint size = 0;
        var cr = CM_Get_DevNode_Registry_PropertyW(devInst, property, out _, null, ref size, 0);
        if (cr != CrBufferSmall || size == 0 || size > 64 * 1024)
            return [];
        var buffer = new byte[size];
        if (CM_Get_DevNode_Registry_PropertyW(devInst, property, out _, buffer, ref size, 0) != CrSuccess)
            return [];
        // REG_MULTI_SZ: UTF-16 strings, each ending in NUL, the list ending in an empty string.
        return System.Text.Encoding.Unicode.GetString(buffer, 0, (int)Math.Min(size, (uint)buffer.Length))
            .Split('\0', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    public int ForceInstall(string hardwareId, string infPath, out bool rebootRequired)
    {
        rebootRequired = false;
        try
        {
            if (UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, hardwareId, infPath, InstallFlagForce | InstallFlagNonInteractive, out var reboot))
            {
                rebootRequired = reboot != 0;
                return 0;
            }
            var err = Marshal.GetLastWin32Error();
            return err == 0 ? -1 : err;
        }
        catch (Win32Exception ex)
        {
            return ex.NativeErrorCode == 0 ? -1 : ex.NativeErrorCode;
        }
        catch
        {
            return -1;
        }
    }

    public int? ProblemCode(string deviceInstanceId)
    {
        try
        {
            if (CM_Locate_DevNodeW(out var devInst, deviceInstanceId, CmLocateDevNodeNormal) != CrSuccess) return null;
            if (CM_Get_DevNode_Status(out var status, out var problem, devInst, 0) != CrSuccess) return null;
            if ((status & DnHasProblem) != 0) return (int)problem;
            return (status & DnStarted) != 0 ? 0 : null;
        }
        catch
        {
            return null;
        }
    }

    public string? CurrentDriverInf(string deviceInstanceId)
    {
        try
        {
            if (CM_Locate_DevNodeW(out var devInst, deviceInstanceId, CmLocateDevNodeNormal) != CrSuccess) return null;
            return ReadDriverInf(devInst);
        }
        catch
        {
            return null;
        }
    }

    public IReadOnlyList<string>? DevicesUsingDriverInf(string publishedInf)
    {
        if (string.IsNullOrWhiteSpace(publishedInf)) return null;
        var target = publishedInf.Trim();
        try
        {
            const uint CmGetIdListFilterPresent = 0x00000100;
            if (CM_Get_Device_ID_List_SizeW(out var charCount, null, CmGetIdListFilterPresent) != CrSuccess || charCount == 0 || charCount > 2 * 1024 * 1024)
                return null;
            var buffer = new char[charCount];
            if (CM_Get_Device_ID_ListW(null, buffer, charCount, CmGetIdListFilterPresent) != CrSuccess)
                return null;
            var allIds = new string(buffer).Split('\0', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var matches = new List<string>();
            foreach (var id in allIds)
            {
                if (CM_Locate_DevNodeW(out var devInst, id, CmLocateDevNodeNormal) != CrSuccess) continue;
                var inf = ReadDriverInf(devInst);
                if (string.Equals(inf, target, StringComparison.OrdinalIgnoreCase))
                    matches.Add(id);
            }
            return matches;
        }
        catch
        {
            return null;
        }
    }

    private static string? ReadDriverInf(uint devInst)
    {
        var key = DevpkeyDeviceDriverInfPath;
        uint size = 0;
        var cr = CM_Get_DevNode_PropertyW(devInst, in key, out _, null, ref size, 0);
        if (cr != CrBufferSmall || size == 0 || size > 4096) return null;
        var buffer = new byte[size];
        if (CM_Get_DevNode_PropertyW(devInst, in key, out _, buffer, ref size, 0) != CrSuccess) return null;
        var text = System.Text.Encoding.Unicode.GetString(buffer, 0, (int)Math.Min(size, (uint)buffer.Length)).TrimEnd('\0').Trim();
        return text.Length > 0 ? text : null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct DevPropKey(Guid fmtid, uint pid)
    {
        public readonly Guid Fmtid = fmtid;
        public readonly uint Pid = pid;
    }

    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Get_DevNode_Status(out uint pulStatus, out uint pulProblemNumber, uint dnDevInst, uint ulFlags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Locate_DevNodeW(out uint pdnDevInst, string pDeviceID, uint ulFlags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID_List_SizeW(out uint pulLen, string? pszFilter, uint ulFlags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID_ListW(string? pszFilter, [Out] char[] buffer, uint bufferLen, uint ulFlags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_DevNode_Registry_PropertyW(
        uint dnDevInst, uint ulProperty, out uint pulRegDataType, [Out] byte[]? buffer, ref uint pulLength, uint ulFlags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_DevNode_PropertyW(
        uint dnDevInst, in DevPropKey propertyKey, out uint propertyType, [Out] byte[]? buffer, ref uint bufferSize, uint ulFlags);

    [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UpdateDriverForPlugAndPlayDevicesW(
        IntPtr hwndParent, string hardwareId, string fullInfPath, uint installFlags, out int rebootRequired);
}
