using System.Collections.Concurrent;

namespace RemotePCDiagnostics.Core;

/// <summary>The descriptor of every built-in module that ever shipped, including retired ones. Never shrinks.</summary>
public static class BuiltInModules
{
    public static IReadOnlyList<ModuleDescriptor> Descriptors { get; } =
    [
        new(ModuleIds.Osquery, ModuleSlugs.Osquery, "Hardware inventory", ModuleKind.Check, ModuleGroups.Hardware, 100) { Quick = true, IconKey = "hw", VisualSlug = "hardware-inventory" },
        new(ModuleIds.Sensors, ModuleSlugs.Sensors, "Temperatures & fans", ModuleKind.Check, ModuleGroups.Hardware, 200) { Quick = true, IconKey = "temp", VisualSlug = "sensors" },
        new(ModuleIds.Cooling, ModuleSlugs.Cooling, "Cooling test", ModuleKind.OnDemand, ModuleGroups.Hardware, 250) { IconKey = "fan", VisualSlug = "cooling" },
        new(ModuleIds.DeviceSensors, ModuleSlugs.DeviceSensors, "Motion, light & presence sensors", ModuleKind.Check, ModuleGroups.Hardware, 260) { Quick = true, IconKey = "chip", VisualSlug = "device-sensors" },
        new(ModuleIds.DeviceDrivers, ModuleSlugs.DeviceDrivers, "Device Manager & drivers", ModuleKind.Check, ModuleGroups.Hardware, 300) { IconKey = "hw", VisualSlug = "device-drivers" },
        new(ModuleIds.UsbPorts, ModuleSlugs.UsbPorts, "USB ports & devices", ModuleKind.Check, ModuleGroups.Hardware, 350) { Quick = true, IconKey = "usb", VisualSlug = "usb" },
        new(ModuleIds.Displays, ModuleSlugs.Displays, "Displays & video outputs", ModuleKind.Check, ModuleGroups.Hardware, 360) { Quick = true, IconKey = "pc", VisualSlug = "displays" },
        new(ModuleIds.BiosFirmware, ModuleSlugs.BiosFirmware, "BIOS & firmware", ModuleKind.Check, ModuleGroups.Hardware, 400) { IconKey = "chip", VisualSlug = "bios" },
        new(ModuleIds.DriveHealth, ModuleSlugs.DriveHealth, "Drive health & free space", ModuleKind.Check, ModuleGroups.Storage, 100) { Quick = true, IconKey = "health", VisualSlug = "drive-health" },
        new(ModuleIds.ResourceHogs, ModuleSlugs.ResourceHogs, "Resource hogs & uptime", ModuleKind.Check, ModuleGroups.Cpu, 100) { Quick = true, IconKey = "cpu", VisualSlug = "resource-hogs" },
        new(ModuleIds.BatteryPower, ModuleSlugs.BatteryPower, "Battery & power plan", ModuleKind.Check, ModuleGroups.Power, 100) { IconKey = "battery", VisualSlug = "battery" },
        new(ModuleIds.SleepWake, ModuleSlugs.SleepWake, "Sleep, wake & standby drain", ModuleKind.Check, ModuleGroups.Power, 200) { IconKey = "health", VisualSlug = "sleep-wake" },
        new(ModuleIds.ChargerReplug, ModuleSlugs.ChargerReplug, "Charger replug test", ModuleKind.OnDemand, ModuleGroups.Power, 300) { Page = "interactive", IconKey = "battery", VisualSlug = "charger" },
        new(ModuleIds.BatteryDrain, ModuleSlugs.BatteryDrain, "Battery drain & runtime test", ModuleKind.OnDemand, ModuleGroups.Power, 400) { Page = "interactive", RequiresAgent = true, IconKey = "battery", VisualSlug = "battery" },
        new(ModuleIds.Network, ModuleSlugs.Network, "Network & Wi-Fi", ModuleKind.Check, ModuleGroups.Network, 100) { Quick = true, IconKey = "adp", VisualSlug = "wifi" },
        new(ModuleIds.WifiConnect, ModuleSlugs.WifiConnect, "Wi-Fi connect test", ModuleKind.OnDemand, ModuleGroups.Network, 300) { Page = "interactive", IconKey = "net", VisualSlug = "wifi" },
        new(ModuleIds.EthernetPort, ModuleSlugs.EthernetPort, "Ethernet port test", ModuleKind.OnDemand, ModuleGroups.Network, 400) { Page = "interactive", IconKey = "adp", VisualSlug = "ethernet" },
        new(ModuleIds.Services, ModuleSlugs.Services, "Services", ModuleKind.Check, ModuleGroups.Windows, 100) { Quick = true, IconKey = "svc", VisualSlug = "services" },
        new(ModuleIds.EventLog, ModuleSlugs.EventLog, "Windows error log", ModuleKind.Check, ModuleGroups.Windows, 200) { IconKey = "log", VisualSlug = "event-log" },
        new(ModuleIds.Crashes, ModuleSlugs.Crashes, "Crashes & unexpected restarts", ModuleKind.Check, ModuleGroups.Windows, 300) { Quick = true, IconKey = "crash", VisualSlug = "crashes" },
        new(ModuleIds.WindowsMaintenance, ModuleSlugs.WindowsMaintenance, "Windows maintenance", ModuleKind.Check, ModuleGroups.Windows, 350) { IconKey = "refresh", VisualSlug = "windows-maintenance" },
        new(ModuleIds.Programs, ModuleSlugs.Programs, "Programs & updates", ModuleKind.Check, ModuleGroups.Apps, 100) { IconKey = "prog", VisualSlug = "programs" },
        new(ModuleIds.OfficeAddins, ModuleSlugs.OfficeAddins, "Outlook & Office add-ins", ModuleKind.Check, ModuleGroups.Apps, 150) { IconKey = "prog", VisualSlug = "programs" },
        new(ModuleIds.StartupItems, ModuleSlugs.StartupItems, "Startup apps & bloatware", ModuleKind.Check, ModuleGroups.Apps, 160) { IconKey = "prog", VisualSlug = "programs" },
        // After the checks that read the same processes and services, so they don't disturb each other.
        new(ModuleIds.MemoryScan, ModuleSlugs.MemoryScan, "Memory & startup apps", ModuleKind.Check, ModuleGroups.Memory, 50) { RunAfter = [ModuleIds.ResourceHogs, ModuleIds.Services], IconKey = "mem", VisualSlug = "resource-hogs" },
        new(ModuleIds.StorageScan, ModuleSlugs.StorageScan, "Caches & leftovers", ModuleKind.Check, ModuleGroups.Storage, 150) { RunAfter = [ModuleIds.ResourceHogs], IconKey = "disk", VisualSlug = "disk-scan" },
        new(ModuleIds.DeveloperSetup, ModuleSlugs.DeveloperSetup, "Developer setup", ModuleKind.Check, ModuleGroups.Apps, 200) { IconKey = "settings", VisualSlug = "developer-setup" },
        // These leaf runners stay registered for stored history and internal use. The shop runs the combined WindowsIntegrity test.
        new(ModuleIds.DismScanHealth, ModuleSlugs.DismScanHealth, "Windows component store (DISM)", ModuleKind.OnDemand, ModuleGroups.Windows, 400) { Page = "integrity-internal", RequiresAgent = true, IconKey = "cert", VisualSlug = "dism-scan" },
        new(ModuleIds.SfcVerifyOnly, ModuleSlugs.SfcVerifyOnly, "Protected system files (SFC)", ModuleKind.OnDemand, ModuleGroups.Windows, 500) { Page = "integrity-internal", RequiresAgent = true, IconKey = "cert", VisualSlug = "sfc-scan" },
        new(ModuleIds.CpuStress, ModuleSlugs.CpuStress, "CPU stress test", ModuleKind.StressTest, ModuleGroups.Cpu, 200) { IconKey = "cpu", VisualSlug = "cpu-stress" },
        // The stress suite runs CPU, Memory, Disk, GPU, graphics memory, Network: an order only (RunAfter), so one failing test never skips the next.
        new(ModuleIds.MemoryTest, ModuleSlugs.MemoryTest, "Memory test", ModuleKind.StressTest, ModuleGroups.Memory, 100) { RunAfter = [ModuleIds.CpuStress], IconKey = "mem", VisualSlug = "memory-test" },
        new(ModuleIds.WindowsMemoryTest, ModuleSlugs.WindowsMemoryTest, "Windows memory test", ModuleKind.OnDemand, ModuleGroups.Memory, 200) { IconKey = "mem", VisualSlug = "memory-test" },
        new(ModuleIds.KeyboardTest, ModuleSlugs.KeyboardTest, "Keyboard test (every key)", ModuleKind.OnDemand, ModuleGroups.Hardware, 700) { Page = "interactive", IconKey = "hw", VisualSlug = "hardware-inventory" },
        new(ModuleIds.DisplayTest, ModuleSlugs.DisplayTest, "Display test (dead pixels & touch)", ModuleKind.OnDemand, ModuleGroups.Hardware, 710) { Page = "interactive", IconKey = "pc", VisualSlug = "displays" },
        new(ModuleIds.PointerTest, ModuleSlugs.PointerTest, "Mouse, touchpad & touchscreen test", ModuleKind.OnDemand, ModuleGroups.Hardware, 720) { Page = "interactive", IconKey = "pc", VisualSlug = "displays" },
        new(ModuleIds.FingerprintReader, ModuleSlugs.FingerprintReader, "Fingerprint reader test", ModuleKind.OnDemand, ModuleGroups.Hardware, 730) { Page = "interactive", IconKey = "sec", VisualSlug = "hardware-inventory" },
        new(ModuleIds.Benchmark, ModuleSlugs.Benchmark, "Performance & responsiveness benchmark", ModuleKind.OnDemand, ModuleGroups.Hardware, 800) { Page = "certificate", IconKey = "health", VisualSlug = "benchmark" },
        new(ModuleIds.WindowsIntegrity, ModuleSlugs.WindowsIntegrity, "Windows image & system files (DISM, SFC)", ModuleKind.OnDemand, ModuleGroups.Windows, 600) { Page = "checks", RequiresAgent = true, IconKey = "cert", VisualSlug = "sfc-scan" },
        new(ModuleIds.DiskSpeed, ModuleSlugs.DiskSpeed, "Disk speed test", ModuleKind.StressTest, ModuleGroups.Storage, 200) { RunAfter = [ModuleIds.MemoryTest], IconKey = "disk", VisualSlug = "disk-speed" },
        new(ModuleIds.GpuStress, ModuleSlugs.GpuStress, "Graphics (GPU) stress test", ModuleKind.StressTest, ModuleGroups.Graphics, 100) { RunAfter = [ModuleIds.DiskSpeed], IconKey = "gpu", VisualSlug = "gpu-stress" },
        new(ModuleIds.GpuMemory, ModuleSlugs.GpuMemory, "Graphics memory (VRAM) test", ModuleKind.StressTest, ModuleGroups.Graphics, 150) { RunAfter = [ModuleIds.GpuStress], IconKey = "gpu", VisualSlug = "vram" },
        new(ModuleIds.NetworkTest, ModuleSlugs.NetworkTest, "Network stability test", ModuleKind.StressTest, ModuleGroups.Network, 200) { RunAfter = [ModuleIds.GpuStress, ModuleIds.GpuMemory], IconKey = "net", VisualSlug = "network-test" },
        // Sound: the read-only checks (Run all), listed before the interactive audio tests in the same group.
        new(ModuleIds.Sound, ModuleSlugs.Sound, "Sound", ModuleKind.Check, ModuleGroups.Audio, 50) { Quick = true, IconKey = "audio", VisualSlug = "sound" },
        new(ModuleIds.SpeakerToMic, ModuleSlugs.SpeakerToMic, "Speaker to microphone test", ModuleKind.OnDemand, ModuleGroups.Audio, 100) { Page = "interactive", IconKey = "audio", VisualSlug = "audio-test" },
        new(ModuleIds.MicToSpeaker, ModuleSlugs.MicToSpeaker, "Microphone to speaker test", ModuleKind.OnDemand, ModuleGroups.Audio, 200) { Page = "interactive", IconKey = "audio", VisualSlug = "audio-test" },
        new(ModuleIds.SoundCheck, ModuleSlugs.SoundCheck, "Sound check (left and right)", ModuleKind.OnDemand, ModuleGroups.Audio, 300) { Page = "interactive", IconKey = "audio", VisualSlug = "sound" },
        new(ModuleIds.UsbPortCheck, ModuleSlugs.UsbPortCheck, "USB port check", ModuleKind.OnDemand, ModuleGroups.Hardware, 500) { Page = "interactive", IconKey = "usb", VisualSlug = "usb" },
        new(ModuleIds.AudioDevices, ModuleSlugs.AudioDevices, "Every speaker and microphone", ModuleKind.OnDemand, ModuleGroups.Audio, 400) { Page = "interactive", IconKey = "audio", VisualSlug = "sound" },
        new(ModuleIds.DisplayOutputCheck, ModuleSlugs.DisplayOutputCheck, "Video output check", ModuleKind.OnDemand, ModuleGroups.Hardware, 600) { Page = "interactive", IconKey = "pc", VisualSlug = "displays" },
        new(ModuleIds.Webcam, ModuleSlugs.Webcam, "Webcam test", ModuleKind.OnDemand, ModuleGroups.Camera, 100) { Page = "interactive", IconKey = "camera", VisualSlug = "webcam" },
        new(ModuleIds.NpuTest, ModuleSlugs.NpuTest, "NPU (AI accelerator) test", ModuleKind.OnDemand, ModuleGroups.Ai, 100) { IconKey = "chip", VisualSlug = "npu-test" },
        new(ModuleIds.SecurityEssentials, ModuleSlugs.SecurityEssentials, "Security essentials", ModuleKind.Check, ModuleGroups.Security, 50) { Quick = true, IconKey = "sec", VisualSlug = "security-essentials" },
        // After Security essentials: what that one already reports as a problem isn't counted again here. On Linux it needs no Agent.
        new(ModuleIds.SecurityAudit, ModuleSlugs.SecurityAudit, "Security audit", ModuleKind.Check, ModuleGroups.Security, 100) { RunAfter = [ModuleIds.SecurityEssentials], RequiresAgent = !OperatingSystem.IsLinux(), IconKey = "sec", VisualSlug = "security-audit" },
        new(ModuleIds.DiskSpace, ModuleSlugs.DiskSpace, "Large files & folders", ModuleKind.OnDemand, ModuleGroups.Storage, 300) { IconKey = "disk", VisualSlug = "disk-scan" },
        new(ModuleIds.DuplicateFiles, ModuleSlugs.DuplicateFiles, "Duplicate files", ModuleKind.OnDemand, ModuleGroups.Storage, 400) { IconKey = "disk", VisualSlug = "disk-scan" },
        new(ModuleIds.DiskSurfaceScan, ModuleSlugs.DiskSurfaceScan, "Disk surface scan", ModuleKind.OnDemand, ModuleGroups.Storage, 500) { RequiresAgent = true, IconKey = "disk", VisualSlug = "disk-scan" },
        new(ModuleIds.DriveSelfTest, ModuleSlugs.DriveSelfTest, "Drive self-test", ModuleKind.OnDemand, ModuleGroups.Storage, 600) { RequiresAgent = true, IconKey = "disk", VisualSlug = "drive-health" },
        new(ModuleIds.VideoPlayback, ModuleSlugs.VideoPlayback, "Video playback test", ModuleKind.OnDemand, ModuleGroups.Graphics, 300) { IconKey = "play", VisualSlug = "video-playback" },
    ];

    /// <summary>The built-in descriptor for a slug, or null.</summary>
    public static ModuleDescriptor? Find(string? slug) =>
        string.IsNullOrEmpty(slug) ? null : Descriptors.FirstOrDefault(d => string.Equals(d.Slug, slug, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The running-visual asset for a module slug, or for an asset slug a module already uses ("dism-scan", "wifi").
    /// Null when this name has no picture of its own. "benchmark" is the benchmark module's generic picture.
    /// </summary>
    public static string? VisualSlugFor(string? slug)
    {
        if (string.IsNullOrWhiteSpace(slug)) return null;
        if (Find(slug)?.VisualSlug is { Length: > 0 } own) return own;
        return Descriptors.FirstOrDefault(d => string.Equals(d.VisualSlug, slug, StringComparison.OrdinalIgnoreCase))?.VisualSlug;
    }
}

/// <summary>
/// Every module the app knows: the built-in descriptors (including retired ones) plus whatever was registered. A module that can't run
/// on this PC stays here, so History, the export and fix lookups can always name it. <see cref="DiagnosticsService.Modules"/> keeps
/// returning only the runnable modules.
/// </summary>
public sealed class ModuleCatalog
{
    private readonly ConcurrentDictionary<Guid, ModuleDescriptor> _byId = new();
    private readonly ConcurrentDictionary<Guid, IDiagnosticModule> _registered = new();
    private readonly ConcurrentDictionary<Guid, ModuleState> _disabled = new();
    private readonly ConcurrentDictionary<Guid, Type> _details = new();
    private readonly ConcurrentDictionary<Guid, bool> _applies = new();
    private readonly ConcurrentDictionary<Guid, Plugins.ModuleHosting> _hosting = new();

    public ModuleCatalog(IEnumerable<ModuleDescriptor>? known = null)
    {
        foreach (var d in known ?? BuiltInModules.Descriptors) _byId[d.Id] = d;
    }

    /// <summary>A catalog of the built-ins plus <paramref name="modules"/>, for code that only has a module list.</summary>
    public static ModuleCatalog For(IEnumerable<IDiagnosticModule> modules)
    {
        var c = new ModuleCatalog();
        foreach (var m in modules) c.Add(m);
        return c;
    }

    /// <summary>Raised when a module is added or its state changes.</summary>
    public event EventHandler? Changed;

    private IReadOnlyList<ModuleDescriptor>? _allCache;

    /// <summary>Every known descriptor, in group then order.</summary>
    public IReadOnlyList<ModuleDescriptor> All => _allCache ??= BuildAll();

    private IReadOnlyList<ModuleDescriptor> BuildAll() =>
        _byId.Values.OrderBy(d => d.Group, StringComparer.Ordinal).ThenBy(d => d.Order).ThenBy(d => d.Slug, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>Adds a registered module. Its descriptor comes from the module, keeping the built-in Group, Order and links when known.</summary>
    public ModuleDescriptor Add(IDiagnosticModule module, ModuleSource source = ModuleSource.BuiltIn, string? pluginId = null)
    {
        var existing = _byId.GetValueOrDefault(module.Id);
        if (existing is not null && !string.Equals(existing.Slug, module.Name, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Module '{module.Name}' uses the id of '{existing.Slug}' ({module.Id}).");
        if (existing is null && Find(module.Name) is { } slugClash)
            throw new InvalidOperationException($"Module '{module.Name}' uses the slug of module {slugClash.Id}.");
        var d = DescriptorFor(module, existing) with
        {
            Source = existing?.Source == ModuleSource.Plugin ? ModuleSource.Plugin : source, PluginId = pluginId ?? existing?.PluginId,
            DetailsComponent = _details.GetValueOrDefault(module.Id) ?? existing?.DetailsComponent,
        };
        _byId[d.Id] = d;
        _registered[d.Id] = module;
        RaiseChanged();
        return d;
    }

    /// <summary>Adds a descriptor for a module that is known but not loaded (for example a plugin that failed to load).</summary>
    public void AddKnown(ModuleDescriptor descriptor, ModuleState state = ModuleState.Retired)
    {
        _byId.TryAdd(descriptor.Id, descriptor);
        if (state == ModuleState.Disabled) _disabled[descriptor.Id] = state;
        RaiseChanged();
    }

    /// <summary>Sets the module's own details UI (a Razor component type). The component gets the module as its
    /// <c>DiagnosticModule</c> parameter; a module without one is shown in the generic report view.</summary>
    public void SetDetailsComponent(Guid id, Type component)
    {
        _details[id] = component;
        if (_byId.TryGetValue(id, out var d)) _byId[id] = d with { DetailsComponent = component };
        RaiseChanged();
    }

    /// <summary>Where a module runs and how its page is laid out (set by the plugin registrar from its manifest and the process-mode switch).</summary>
    public void SetHosting(Guid id, Plugins.ModuleHosting hosting) { _hosting[id] = hosting; RaiseChanged(); }

    /// <summary>The module's hosting, or null for a module compiled into the app (in process, its details UI replacing the report).</summary>
    public Plugins.ModuleHosting? Hosting(Guid id) => _hosting.GetValueOrDefault(id);

    /// <summary>Records where a registered module came from (set by the plugin registrar, never by the module).</summary>
    public void SetOrigin(Guid id, ModuleSource source, string? pluginId)
    {
        if (_byId.TryGetValue(id, out var d)) _byId[id] = d with { Source = source, PluginId = pluginId };
        RaiseChanged();
    }

    /// <summary>Takes a loaded plugin's placement and dependencies from its manifest (the module itself only knows its id and names).</summary>
    public void Describe(ModuleDescriptor manifest)
    {
        if (!_byId.TryGetValue(manifest.Id, out var d)) return;
        _byId[manifest.Id] = d with { Group = manifest.Group, Order = manifest.Order, DependsOn = manifest.DependsOn, RunAfter = manifest.RunAfter };
        RaiseChanged();
    }

    /// <summary>Records what a detectable module's DetectAsync said: a module that doesn't apply is <see cref="ModuleState.NotPresent"/>.</summary>
    public void SetApplies(Guid id, bool applies) { _applies[id] = applies; RaiseChanged(); }

    /// <summary>Marks a module disabled (a plugin turned off or failed verification).</summary>
    public void Disable(Guid id) { _disabled[id] = ModuleState.Disabled; RaiseChanged(); }

    internal void RaiseChanged() { _allCache = null; try { Changed?.Invoke(this, EventArgs.Empty); } catch { } }

    private static ModuleDescriptor DescriptorFor(IDiagnosticModule m, ModuleDescriptor? known)
    {
        var kind = m is IStressSuiteModule ? ModuleKind.StressTest : m.IncludeInRunAll ? ModuleKind.Check : ModuleKind.OnDemand;
        var display = string.IsNullOrWhiteSpace(m.DisplayName) ? m.Name : m.DisplayName;
        return known is null
            ? new ModuleDescriptor(m.Id, m.Name, display, kind)
            : known with { Slug = m.Name, DisplayName = display, Kind = kind };
    }

    public ModuleDescriptor? Get(Guid id) => _byId.GetValueOrDefault(id);

    /// <summary>The descriptor for a slug (case-insensitive), or null.</summary>
    public ModuleDescriptor? Find(string? slug) =>
        string.IsNullOrEmpty(slug) ? null : _byId.Values.FirstOrDefault(d => string.Equals(d.Slug, slug, StringComparison.OrdinalIgnoreCase));

    /// <summary>The registered module for an id, whether or not it can run here.</summary>
    public IDiagnosticModule? ModuleFor(Guid id) => _registered.GetValueOrDefault(id);

    /// <summary>Whether a known module can run on this PC now. Unknown ids are <see cref="ModuleState.Retired"/>.</summary>
    public ModuleState StateOf(Guid id)
    {
        if (_disabled.TryGetValue(id, out var s)) return s;
        if (!_registered.TryGetValue(id, out var m)) return ModuleState.Retired;
        if (m is IHardwareGatedModule g && !g.IsPresent) return ModuleState.NotPresent;
        if (m is IDetectableModule && !_applies.GetValueOrDefault(id)) return ModuleState.NotPresent;
        return ModuleState.Available;
    }

    /// <summary>The module's name for people. An unknown slug is shown as itself with "(unknown module)".</summary>
    public string DisplayName(Guid id) => Get(id)?.DisplayName ?? $"{id} (unknown module)";

    /// <summary>The module's name for people, by slug; the slug itself when the catalog doesn't know it.</summary>
    public string DisplayName(string slug) => Find(slug)?.DisplayName ?? slug;

    /// <summary>Known descriptors that can run here now.</summary>
    public IReadOnlyList<ModuleDescriptor> Available => GetAvailable();

    private IReadOnlyList<ModuleDescriptor> GetAvailable() => All.Where(d => StateOf(d.Id) == ModuleState.Available).ToList();
}
