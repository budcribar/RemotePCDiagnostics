using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace RemotePCDiagnostics.Core.DataSources;

/// <summary>One present device and the driver it uses. A value Windows doesn't have is null.</summary>
public sealed record InstalledDriver(
    string DeviceId, string? DeviceName, string? Description, string? HardwareId, string? DeviceClass, string? InfName,
    string? Manufacturer, string? Provider, string? Version, DateOnly? Date)
{
    // The first check of a file is the slow part: on a build machine 5.3 s for all of them, and 0.1 s for listing the devices.
    private const int ChecksAtOnce = 8;

    /// <summary>
    /// The drivers as Win32_PnPSignedDriver rows. Many devices share a driver, so each INF's signature is checked once, several at a time.
    /// Throws when <paramref name="isSigned"/> can't tell (null): a driver must not pass as signed because the check didn't work.
    /// </summary>
    public static IReadOnlyList<WmiRow> ToRows(IReadOnlyList<InstalledDriver> drivers, Func<string, bool?> isSigned, CancellationToken ct = default)
    {
        var signed = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var infs = drivers.Select(d => d.InfName).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);
        foreach (var (inf, answer) in infs.AsParallel().WithDegreeOfParallelism(ChecksAtOnce).WithCancellation(ct).Select(inf => (inf, isSigned(inf))))
            signed[inf] = answer ?? throw new InvalidOperationException($"The signature of {inf} couldn't be checked.");
        return [.. drivers.Select(d => WmiRow.From(
        [
            new("DeviceID", d.DeviceId),
            new("DeviceName", d.DeviceName),
            new("Description", d.Description),
            new("HardWareID", d.HardwareId),
            new("DeviceClass", d.DeviceClass),
            new("InfName", d.InfName),
            new("Manufacturer", d.Manufacturer),
            new("DriverProviderName", d.Provider),
            new("DriverVersion", d.Version),
            // As WMI writes a date without a time.
            new("DriverDate", d.Date is { } date ? date.ToString("yyyyMMdd", CultureInfo.InvariantCulture) + "000000.******+***" : null),
            new("IsSigned", d.InfName is null ? null : signed[d.InfName]),
        ]))];
    }
}

/// <summary>
/// Remembers which driver files are signed, so an unchanged file isn't checked again. A read that ran out of time keeps the answers it got.
/// Only signed files are remembered: an unsigned or unreadable one may have been fixed since.
/// </summary>
public sealed class SignedFiles
{
    private readonly ConcurrentDictionary<(string Path, DateTime Written, long Size), bool> _signed = new();

    public bool? Ask(string path, Func<string, bool?> isSigned)
    {
        var file = new FileInfo(path);
        if (!file.Exists) return isSigned(path);
        var key = (path.ToUpperInvariant(), file.LastWriteTimeUtc, file.Length);
        if (_signed.ContainsKey(key)) return true;
        var answer = isSigned(path);
        if (answer == true) _signed[key] = true;
        return answer;
    }
}

/// <summary>
/// Reads the installed drivers from the device manager (<c>cfgmgr32.dll</c>) and checks their signatures with <c>setupapi.dll</c>: the
/// values of Win32_PnPSignedDriver without WMI, for its rows that are a device (it also has printers, without a device name). Only reads.
/// </summary>
[Simulation.HardwareAccess]
public static class InstalledDriverReader
{
    // For the life of the Agent, so only the first list after it starts waits for the signatures.
    private static readonly SignedFiles Signed = new();

    private const uint CrSuccess = 0;
    private const uint CrBufferSmall = 0x1A;
    private const uint GetIdListPresent = 0x100;

    // devpkey.h: DEVPKEY_Device_* and DEVPKEY_Device_Driver*.
    private static readonly Guid Device = new("a45c254e-df1c-4efd-8020-67d146a850e0");
    private static readonly Guid Driver = new("a8b865dd-2e3d-4094-ad97-e593a70c75d6");
    private static readonly DevPropKey DeviceDesc = new(Device, 2), HardwareIds = new(Device, 3), Class = new(Device, 9), Manufacturer = new(Device, 13);
    private static readonly DevPropKey DriverDate = new(Driver, 2), DriverVersion = new(Driver, 3), DriverDesc = new(Driver, 4),
        DriverInfPath = new(Driver, 5), DriverProvider = new(Driver, 9);

    /// <summary>The rows Win32_PnPSignedDriver would give. Throws when the list or a signature can't be read.</summary>
    public static IReadOnlyList<WmiRow> Read(ILogger? log, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var sw = Stopwatch.StartNew();
        var drivers = List(ct);
        var listed = sw.ElapsedMilliseconds;
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF");
        var rows = InstalledDriver.ToRows(drivers, inf => OperatingSystem.IsWindows() ? Signed.Ask(Path.Combine(folder, inf), path => OperatingSystem.IsWindows() ? IsSigned(path, log) : null) : null, ct);
        log.Line($"driver list: rows={rows.Count} list ms={listed} signatures ms={sw.ElapsedMilliseconds - listed}");
        return rows;
    }

    [SupportedOSPlatform("windows")]
    private static List<InstalledDriver> List(CancellationToken ct)
    {
        Check(CM_Get_Device_ID_List_SizeW(out var length, null, GetIdListPresent));
        // Room for devices plugged in between the two calls.
        var buffer = new char[length + 4096];
        Check(CM_Get_Device_ID_ListW(null, buffer, (uint)buffer.Length, GetIdListPresent));

        var drivers = new List<InstalledDriver>();
        foreach (var id in new string(buffer).Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            ct.ThrowIfCancellationRequested();
            // Unplugged since it was listed.
            if (CM_Locate_DevNodeW(out var node, id, 0) != CrSuccess) continue;
            // As in WMI, the name is the device's and the description is the driver's: a volume's differ (its label, "WPD FileSystem Volume Driver").
            // WMI writes the ID and the class in capitals; the checks compare them with other WMI answers.
            drivers.Add(new(id.ToUpperInvariant(), Text(node, DeviceDesc), Text(node, DriverDesc), Text(node, HardwareIds), Text(node, Class)?.ToUpperInvariant(),
                Text(node, DriverInfPath), Text(node, Manufacturer), Text(node, DriverProvider), Text(node, DriverVersion), Date(node, DriverDate)));
        }
        return drivers;

        static void Check(uint result)
        {
            if (result != CrSuccess) throw new InvalidOperationException($"Listing the devices failed (CONFIGRET 0x{result:X}).");
        }
    }

    /// <summary>The property's text; the first one of a list.</summary>
    [SupportedOSPlatform("windows")]
    private static string? Text(uint node, DevPropKey key)
    {
        if (Property(node, key) is not { } bytes) return null;
        var text = Encoding.Unicode.GetString(bytes);
        var end = text.IndexOf('\0');
        // Not trimmed: a name of only spaces still counts as a name, as in WMI's answer.
        text = end < 0 ? text : text[..end];
        return text.Length > 0 ? text : null;
    }

    [SupportedOSPlatform("windows")]
    private static DateOnly? Date(uint node, DevPropKey key) =>
        Property(node, key) is { Length: 8 } bytes && BitConverter.ToInt64(bytes) is > 0 and var time
            ? DateOnly.FromDateTime(DateTime.FromFileTimeUtc(time))
            : null;

    [SupportedOSPlatform("windows")]
    private static byte[]? Property(uint node, DevPropKey key)
    {
        uint size = 0;
        if (CM_Get_DevNode_PropertyW(node, in key, out _, null, ref size, 0) != CrBufferSmall || size == 0) return null;
        var buffer = new byte[size];
        return CM_Get_DevNode_PropertyW(node, in key, out _, buffer, ref size, 0) == CrSuccess ? buffer : null;
    }

    /// <summary>Whether the driver's catalog is signed; null when Windows couldn't tell.</summary>
    [SupportedOSPlatform("windows")]
    private static bool? IsSigned(string infPath, ILogger? log)
    {
        var info = new byte[SignerInfoSize];
        BitConverter.TryWriteBytes(info, SignerInfoSize);
        if (SetupVerifyInfFileW(infPath, IntPtr.Zero, info)) return true;
        var error = Marshal.GetLastPInvokeError();
        switch ((uint)error)
        {
            case 0xE0000241: // ERROR_AUTHENTICODE_TRUSTED_PUBLISHER
            case 0xE0000242: // ERROR_AUTHENTICODE_TRUST_NOT_ESTABLISHED: signed, by a publisher this PC wasn't told to always trust
                return true;
            case 0xE000022F: // ERROR_NO_CATALOG_FOR_OEM_INF
            case 0xE000023F: // ERROR_NO_AUTHENTICODE_CATALOG
            case 0xE000024B: // ERROR_FILE_HASH_NOT_IN_CATALOG
            case 0x800B0100: // TRUST_E_NOSIGNATURE
                return false;
            default:
                log.Line($"driver list: checking the signature of {Path.GetFileName(infPath)} failed (0x{error:X8}: {new Win32Exception(error).Message})");
                return null;
        }
    }

    // SP_INF_SIGNER_INFO_V2_W: cbSize, three texts of MAX_PATH characters, SignerScore.
    private const int SignerInfoSize = 4 + 3 * 260 * 2 + 4;

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct DevPropKey(Guid fmtid, uint pid)
    {
        public readonly Guid Fmtid = fmtid;
        public readonly uint Pid = pid;
    }

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID_List_SizeW(out uint length, string? filter, uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID_ListW(string? filter, [Out] char[] buffer, uint bufferLength, uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Locate_DevNodeW(out uint node, string deviceId, uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_DevNode_PropertyW(uint node, in DevPropKey key, out uint type, [Out] byte[]? buffer, ref uint size, uint flags);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupVerifyInfFileW(string infName, IntPtr platformInfo, [In, Out] byte[] signerInfo);
}
