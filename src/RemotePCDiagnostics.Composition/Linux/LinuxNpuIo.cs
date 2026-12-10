using RemotePCDiagnostics.Core.Npu;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Detects Linux NPU / neural accelerator devices via <c>/sys/class/accel/accel*</c> (e.g. Intel VPU <c>intel_vpu</c>,
/// AMD XDNA <c>amdxdna</c>) and PCI processing accelerators (class <c>0x1200</c>).
/// </summary>
public sealed class LinuxNpuIo(LinuxSystemFiles? files = null) : INpuIo
{
    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;

    public IReadOnlyList<NpuDevice> ListDevices() => DiscoverDevices(_files);

    public static IReadOnlyList<NpuDevice> DiscoverDevices(LinuxSystemFiles files)
    {
        var list = new List<NpuDevice>();
        var seenPci = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in files.Names("/sys/class/accel"))
        {
            if (!entry.StartsWith("accel", StringComparison.Ordinal)) continue;
            var dir = "/sys/class/accel/" + entry;
            var driver = files.LinkName(dir + "/device/driver") ?? "accel";
            var vendorHex = files.Text(dir + "/device/vendor");
            var deviceHex = files.Text(dir + "/device/device");
            var vendor = VendorName(vendorHex, driver);
            var name = DeviceName(driver, vendor, deviceHex);
            var pciAddr = files.LinkName(dir + "/device");
            if (pciAddr is not null) seenPci.Add(pciAddr);

            list.Add(new NpuDevice(
                Id: "/dev/accel/" + entry,
                Name: name,
                Vendor: vendor,
                DriverVersion: driver,
                Status: "OK",
                ProblemCode: 0,
                Source: NpuSource.PnP,
                HardwareId: vendorHex is not null && deviceHex is not null ? $"{vendorHex}:{deviceHex}" : null,
                Compute: NpuComputeLevel.GenericMl));
        }

        // Also check PCI class 0x1200xx (Processing accelerators) not already under /sys/class/accel
        foreach (var pci in files.Names("/sys/bus/pci/devices"))
        {
            if (seenPci.Contains(pci)) continue;
            var dir = "/sys/bus/pci/devices/" + pci;
            var cls = files.Text(dir + "/class");
            if (cls is null || !cls.StartsWith("0x12", StringComparison.OrdinalIgnoreCase)) continue;
            var driver = files.LinkName(dir + "/driver");
            var vendorHex = files.Text(dir + "/vendor");
            var deviceHex = files.Text(dir + "/device");
            var vendor = VendorName(vendorHex, driver);
            var name = DeviceName(driver, vendor, deviceHex);
            list.Add(new NpuDevice(
                Id: "PCI\\" + pci,
                Name: name,
                Vendor: vendor,
                DriverVersion: driver,
                Status: driver is not null ? "OK" : "No driver loaded",
                ProblemCode: driver is not null ? 0 : 28,
                Source: NpuSource.PnP,
                HardwareId: vendorHex is not null && deviceHex is not null ? $"{vendorHex}:{deviceHex}" : null,
                Compute: NpuComputeLevel.Unknown));
        }

        return list;
    }

    public Task<NpuWorkloadResult> RunWorkloadAsync(NpuDevice device, NpuWorkloadRequest request, CancellationToken ct) =>
        Task.FromException<NpuWorkloadResult>(
            new NpuDirect3DUnsupportedException($"{device.Name} is detected on Linux, but compute workload verification requires the vendor NPU runtime."));

    private static string VendorName(string? vendorHex, string? driver)
    {
        if (string.Equals(vendorHex, "0x8086", StringComparison.OrdinalIgnoreCase) || driver?.Contains("intel", StringComparison.OrdinalIgnoreCase) == true)
            return "Intel";
        if (string.Equals(vendorHex, "0x1022", StringComparison.OrdinalIgnoreCase) || driver?.Contains("amd", StringComparison.OrdinalIgnoreCase) == true)
            return "AMD";
        if (string.Equals(vendorHex, "0x10de", StringComparison.OrdinalIgnoreCase))
            return "NVIDIA";
        if (string.Equals(vendorHex, "0x17cb", StringComparison.OrdinalIgnoreCase) || driver?.Contains("qcom", StringComparison.OrdinalIgnoreCase) == true)
            return "Qualcomm";
        return vendorHex ?? "Unknown";
    }

    private static string DeviceName(string? driver, string vendor, string? deviceHex) => driver?.ToLowerInvariant() switch
    {
        "intel_vpu" => "Intel AI Boost NPU",
        "amdxdna" => "AMD Ryzen AI NPU (XDNA)",
        "habanalabs" => "Intel Gaudi AI Accelerator",
        _ => $"{vendor} Neural Processing Unit{(deviceHex is not null ? $" ({deviceHex})" : "")}",
    };
}
