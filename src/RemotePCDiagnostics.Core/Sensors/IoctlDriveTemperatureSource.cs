using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace RemotePCDiagnostics.Core.Sensors;

/// <summary>
/// Drive temperatures from the storage driver (<c>IOCTL_STORAGE_QUERY_PROPERTY</c>, StorageDeviceTemperatureProperty). The drive is
/// opened with no read or write access, which a standard user may do, so this works in the app without the Agent. NVMe drives and most
/// SATA drives answer; a drive that doesn't is left out. One read is reused for a few seconds, since drive temperatures change slowly.
/// </summary>
public sealed class IoctlDriveTemperatureSource(TimeSpan? reuseFor = null, Func<DateTime>? utcNow = null) : IDriveTemperatureSource
{
    private const uint ShareReadWrite = 3, OpenExisting = 3, IoctlStorageQueryProperty = 0x002D1400;
    private const int StorageDeviceProperty = 0, StorageDeviceTemperatureProperty = 52, MaxDisk = 31;
    private const int ErrorFileNotFound = 2, ErrorPathNotFound = 3;
    private readonly TimeSpan _reuseFor = reuseFor ?? TimeSpan.FromSeconds(10);
    private readonly Func<DateTime> _now = utcNow ?? (() => DateTime.UtcNow);
    private readonly object _gate = new();
    private IReadOnlyList<DriveTemperatureSample>? _last;
    private DateTime _lastAt;

    public IReadOnlyList<DriveTemperatureSample> Read()
    {
        if (!OperatingSystem.IsWindows()) return [];
        lock (_gate)
        {
            if (_last is not null && _now() - _lastAt < _reuseFor) return _last;
            var list = new List<DriveTemperatureSample>();
            var missing = 0;
            for (var n = 0; n <= MaxDisk && missing < 4; n++)
            {
                using var h = CreateFileW($@"\\.\PhysicalDrive{n}", 0, ShareReadWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
                if (h.IsInvalid)
                {
                    if (Marshal.GetLastWin32Error() is ErrorFileNotFound or ErrorPathNotFound) missing++;
                    continue;
                }
                missing = 0;
                var celsius = Query(h, StorageDeviceTemperatureProperty, 512, out var t) ? ParseTemperature(t) : null;
                if (celsius is null) continue;
                var name = Query(h, StorageDeviceProperty, 1024, out var d) ? ParseModel(d) : "";
                list.Add(new DriveTemperatureSample(name.Length > 0 ? name : $"Disk {n}", celsius));
            }
            _last = list;
            _lastAt = _now();
            return _last;
        }
    }

    private static bool Query(SafeFileHandle h, int propertyId, int size, out byte[] answer)
    {
        // STORAGE_PROPERTY_QUERY { PropertyId, QueryType = PropertyStandardQuery (0), AdditionalParameters[1] }.
        var query = new byte[12];
        BinaryPrimitives.WriteInt32LittleEndian(query, propertyId);
        answer = new byte[size];
        if (!DeviceIoControl(h, IoctlStorageQueryProperty, query, query.Length, answer, answer.Length, out var got, IntPtr.Zero)) return false;
        answer = answer[..got];
        return true;
    }

    /// <summary>
    /// The drive's own temperature from a STORAGE_TEMPERATURE_DATA_DESCRIPTOR: a 24-byte header (InfoCount at 12) and then 16-byte
    /// STORAGE_TEMPERATURE_INFO entries (Index at 0, Temperature in °C at 2). Entry index 0 is the composite temperature; when it is
    /// missing, the hottest entry. Null when the answer is short or holds no plausible temperature.
    /// </summary>
    public static double? ParseTemperature(ReadOnlySpan<byte> d)
    {
        if (d.Length < 24) return null;
        var count = BinaryPrimitives.ReadUInt16LittleEndian(d[12..]);
        double? composite = null, hottest = null;
        for (var i = 0; i < count && 24 + (i + 1) * 16 <= d.Length; i++)
        {
            var e = d.Slice(24 + i * 16, 16);
            double c = BinaryPrimitives.ReadInt16LittleEndian(e[2..]);
            if (GpuTemperatureFallback.Valid(c) is null) continue;
            if (BinaryPrimitives.ReadUInt16LittleEndian(e) == 0) composite ??= c;
            if (hottest is null || c > hottest) hottest = c;
        }
        return composite ?? hottest;
    }

    /// <summary>"Vendor Product" from a STORAGE_DEVICE_DESCRIPTOR (VendorIdOffset at 12, ProductIdOffset at 16), as Drive health names drives.</summary>
    public static string ParseModel(ReadOnlySpan<byte> d)
    {
        if (d.Length < 20) return "";
        var vendor = AsciiAt(d, BinaryPrimitives.ReadInt32LittleEndian(d[12..]));
        var product = AsciiAt(d, BinaryPrimitives.ReadInt32LittleEndian(d[16..]));
        var model = vendor.Length > 0 && !vendor.Equals("ATA", StringComparison.OrdinalIgnoreCase) && !product.StartsWith(vendor, StringComparison.OrdinalIgnoreCase)
            ? vendor + " " + product : product;
        return model.Trim();
    }

    private static string AsciiAt(ReadOnlySpan<byte> d, int offset)
    {
        if (offset <= 0 || offset >= d.Length) return "";
        var rest = d[offset..];
        var end = rest.IndexOf((byte)0);
        return Encoding.ASCII.GetString(end < 0 ? rest : rest[..end]).Trim();
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[] inBuffer, int inSize, byte[] outBuffer, int outSize, out int returned, IntPtr overlapped);
}
