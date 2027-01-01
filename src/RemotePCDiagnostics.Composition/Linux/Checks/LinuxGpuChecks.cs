using System.Globalization;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>Shared Linux DRM GPU discovery from <c>/sys/class/drm/card*</c>.</summary>
public static class LinuxGpuDiscovery
{
    public sealed record LinuxGpuInfo(
        string CardName,
        string Vendor,
        string Driver,
        string? PciId,
        long? VramTotalBytes,
        long? VramUsedBytes,
        bool HasRenderNode);

    public static IReadOnlyList<LinuxGpuInfo> Discover(LinuxSystemFiles files)
    {
        var list = new List<LinuxGpuInfo>();
        var renderNodes = files.Names("/dev/dri").Any(n => n.StartsWith("renderD", StringComparison.Ordinal));

        foreach (var entry in files.Names("/sys/class/drm"))
        {
            if (!entry.StartsWith("card", StringComparison.Ordinal) || entry.Contains('-')) continue;
            var devDir = $"/sys/class/drm/{entry}/device";
            var vendorHex = files.Text(devDir + "/vendor");
            var deviceHex = files.Text(devDir + "/device");
            var driver = files.LinkName(devDir + "/driver") ?? "unknown";
            if (vendorHex is null && driver == "unknown") continue;

            var vendor = vendorHex?.ToLowerInvariant() switch
            {
                "0x8086" => "Intel",
                "0x1002" => "AMD",
                "0x10de" => "NVIDIA",
                "0x1af4" => "VirtIO",
                "0x15ad" => "VMware",
                "0x1234" => "QEMU",
                _ => vendorHex ?? "GPU",
            };

            var vramTotal = files.Long(devDir + "/mem_info_vram_total");
            var vramUsed = files.Long(devDir + "/mem_info_vram_used");
            var pciId = vendorHex is not null && deviceHex is not null ? $"{vendorHex}:{deviceHex}" : null;

            list.Add(new LinuxGpuInfo(entry, vendor, driver, pciId, vramTotal, vramUsed, renderNodes));
        }

        return list;
    }
}

/// <summary>
/// Linux graphics stress &amp; telemetry check: discovers DRM GPUs, probes Vulkan/OpenGL/NVIDIA acceleration,
/// and reads live GPU temperatures from hwmon.
/// </summary>
public sealed class LinuxGpuStressCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null)
    : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.GpuStress;
    public override Guid Id => ModuleIds.GpuStress;
    public override string DisplayName => "Graphics stress test";
    protected override string FailedMessage => "Graphics hardware couldn't be probed.";

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.ReportStep(1, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.Detecting"));
        var gpus = LinuxGpuDiscovery.Discover(Files);
        var sensors = new LinuxHwmonSensorProvider(Files).Read();
        var gpuTemps = sensors.Readings
            .Where(r => r.HardwareType == HardwareKind.Gpu && r.SensorType == SensorKind.Temperature && r.IsLive)
            .ToList();

        if (gpus.Count == 0)
        {
            var empty = new AreaCard("gpu-stress", "Graphics adapters", AreaLevel.Neutral, "No hardware GPU", "/sys/class/drm", ["Adapter", "Status"], []);
            return new AreaReport([empty], "No hardware GPU detected", DiagnosticStatus.Ok);
        }

        progress?.ReportStep(2, 2, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.Probing"));
        var glxOut = await RunAsync("glxinfo", ["-B"], ct).ConfigureAwait(false);
        var vulkanOut = await RunAsync("vulkaninfo", ["--summary"], ct).ConfigureAwait(false);
        var nvSmi = await RunAsync("nvidia-smi", ["--query-gpu=name,temperature.gpu,utilization.gpu,clocks.gr", "--format=csv,noheader"], ct).ConfigureAwait(false);

        var renderer = ExtractLine(glxOut, "OpenGL renderer string:");
        var directRender = ExtractLine(glxOut, "direct rendering:");
        var hasVulkan = !string.IsNullOrWhiteSpace(vulkanOut);

        var rows = new List<AreaRow>();
        foreach (var gpu in gpus)
        {
            var detail = gpu.PciId is not null ? $"PCI {gpu.PciId}, driver {gpu.Driver}" : $"driver {gpu.Driver}";
            rows.Add(new(AreaLevel.Ok, [$"{gpu.Vendor} GPU ({gpu.CardName})", gpu.HasRenderNode ? "Render node ready" : "Display node only"], Detail: detail));
        }
        if (renderer is not null)
            rows.Add(new(renderer.Contains("llvmpipe", StringComparison.OrdinalIgnoreCase) ? AreaLevel.Warning : AreaLevel.Ok,
                ["OpenGL renderer", renderer], Detail: directRender is not null ? $"Direct rendering: {directRender}" : null));
        rows.Add(new(AreaLevel.Neutral, ["Vulkan runtime", hasVulkan ? "Available" : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.VulkanNotDetected")]));
        if (!string.IsNullOrWhiteSpace(nvSmi))
            rows.Add(new(AreaLevel.Ok, ["NVIDIA telemetry", nvSmi.Trim()]));
        foreach (var t in gpuTemps)
            rows.Add(new(t.Value >= 95 ? AreaLevel.Warning : AreaLevel.Ok, [t.SensorName, $"{t.Value:0.#} °C"]));

        var level = gpuTemps.Any(t => t.Value >= 95) ? AreaLevel.Warning : AreaLevel.Ok;
        var headline = $"{gpus.Count} GPU(s) ({string.Join(", ", gpus.Select(g => g.Driver).Distinct())})";
        var card = new AreaCard("gpu-stress", "Graphics hardware & acceleration", level, headline,
            global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.CardMeta"), ["Item", "Value"], rows, PreserveRowOrder: true);
        return new AreaReport([card], renderer is not null ? $"{headline} · {renderer}" : headline, AreaReport.Worst([level]));
    }

    private static string? ExtractLine(string? text, string prefix)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        foreach (var raw in text.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return trimmed[prefix.Length..].Trim();
        }
        return null;
    }
}

/// <summary>
/// VRAM capacity and ECC counters from DRM sysfs and <c>nvidia-smi</c>. Not registered: the graphics memory stress test is
/// <see cref="RemotePCDiagnostics.Core.GpuMemory.GpuMemoryModule"/> over <see cref="LinuxGpuMemorySource"/>, the same check id the
/// stress suite and Admin call. This reader stays for the telemetry it already parsed.
/// </summary>
public sealed class LinuxGpuMemoryCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log = null)
    : LinuxCheck(files, commands, log)
{
    public override string Name => ModuleSlugs.GpuMemory;
    public override Guid Id => ModuleIds.GpuMemory;
    public override string DisplayName => "Graphics memory test";
    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.Failed");

    protected override async Task<AreaReport> CollectAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.ReportStep(1, 1, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.Reading"));
        var gpus = LinuxGpuDiscovery.Discover(Files);
        var nvOut = await RunAsync("nvidia-smi",
            ["--query-gpu=name,memory.total,memory.used,memory.free,ecc.errors.uncorrected.volatile.total", "--format=csv,noheader,nounits"], ct).ConfigureAwait(false);

        var rows = new List<AreaRow>();
        var level = AreaLevel.Ok;

        if (!string.IsNullOrWhiteSpace(nvOut))
        {
            foreach (var raw in nvOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var cols = raw.Split(',').Select(c => c.Trim()).ToArray();
                if (cols.Length < 4) continue;
                var ecc = cols.Length >= 5 && long.TryParse(cols[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out var eccCount) ? eccCount : 0;
                var rowLevel = ecc > 0 ? AreaLevel.Error : AreaLevel.Ok;
                if (rowLevel == AreaLevel.Error) level = AreaLevel.Error;
                rows.Add(new(rowLevel, [cols[0], $"{cols[2]} MiB used / {cols[1]} MiB total ({cols[3]} MiB free)"],
                    Detail: ecc > 0 ? $"{ecc} uncorrected VRAM ECC error(s)" : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.NoEccErrors")));
            }
        }

        foreach (var gpu in gpus)
        {
            if (gpu.VramTotalBytes is > 0)
            {
                var totalMb = gpu.VramTotalBytes.Value / (1024.0 * 1024.0);
                var usedMb = (gpu.VramUsedBytes ?? 0) / (1024.0 * 1024.0);
                rows.Add(new(AreaLevel.Ok, [$"{gpu.Vendor} ({gpu.CardName})", $"{usedMb:0.#} MiB used / {totalMb:0.#} MiB dedicated VRAM"],
                    Detail: $"Driver: {gpu.Driver}"));
            }
            else if (string.IsNullOrWhiteSpace(nvOut))
            {
                rows.Add(new(AreaLevel.Neutral, [$"{gpu.Vendor} ({gpu.CardName})", "Shared system memory (integrated/virtual GPU)"],
                    Detail: $"Driver: {gpu.Driver}"));
            }
        }

        if (rows.Count == 0)
        {
            var empty = new AreaCard("gpu-memory", "Graphics memory", AreaLevel.Neutral, "Unavailable", "No GPU VRAM counters found", ["Adapter", "VRAM"], []);
            return new AreaReport([empty], global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.NoTelemetry"), DiagnosticStatus.Ok);
        }

        var headline = level == AreaLevel.Error
            ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.EccErrorsDetected")
            : $"{AreaModuleBase.Plural(rows.Count, "GPU memory region")} healthy";
        var card = new AreaCard("gpu-memory", "Graphics memory (VRAM)", level, headline,
            "DRM sysfs and nvidia-smi", ["Adapter", "Memory"], rows, PreserveRowOrder: true);
        return new AreaReport([card], headline, AreaReport.Worst([level]));
    }
}
