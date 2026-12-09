using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core.Bios;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>
/// One driver or firmware package the PC maker lists for this model that is newer than what this PC has.
/// </summary>
public sealed record VendorDriverUpdate(
    string Title, string Category, string InstalledVersion, string AvailableVersion, DateOnly? Released,
    string DownloadUrl, string? DetailsUrl = null, long SizeBytes = 0, string PackageId = "", string? HardwareIds = null,
    string? PackageVersion = null, string? BoundDriverInf = null, string? BoundDriverVersion = null, bool? HardwarePresent = null);

/// <summary>
/// Outcome of an in-session vendor driver install for one package, used so the Pending driver updates card can show
/// actual restart status ("Restart required" / "No") instead of "May be needed" and offer a restart step.
/// </summary>
public sealed record VendorDriverInstallOutcome(
    string Vendor,
    string PackageId,
    string InstalledVersionBefore,
    string TargetVersion,
    int ExitCode,
    bool RebootRequired,
    DateTimeOffset CompletedUtc,
    string Outcome = VendorDriverOutcomes.Updated,
    IReadOnlyList<string>? RebootComponents = null);

/// <summary>
/// Record of vendor driver installs (outcomes + detailed per-SoftPaq audit records), optionally persisted across restarts.
/// </summary>
public sealed class VendorDriverInstallLog
{
    private const int MaxRecords = 100;
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly ConcurrentDictionary<string, VendorDriverInstallOutcome> _outcomes = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<VendorDriverInstallRecord> _records = [];
    private readonly Lock _recordsGate = new();
    private readonly string? _persistPath;
    private readonly ILogger? _log;

    public VendorDriverInstallLog(string? persistPath = null, ILogger? log = null)
    {
        _persistPath = persistPath;
        _log = log;
        if (!string.IsNullOrWhiteSpace(_persistPath))
            LoadFromDisk();
    }

    public static string DefaultPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RemotePCDiagnostics", "vendor-driver-installs.json");

    public static string Key(string vendor, string packageId) =>
        $"{(VendorDriverInstaller.NormalizeVendor(vendor) ?? vendor.Trim()).ToLowerInvariant()}:{packageId.Trim()}";

    public void Record(VendorDriverInstallOutcome outcome) =>
        _outcomes[Key(outcome.Vendor, outcome.PackageId)] = outcome;

    public void RecordAudit(VendorDriverInstallRecord record)
    {
        lock (_recordsGate)
        {
            _records.Insert(0, record);
            if (_records.Count > MaxRecords) _records.RemoveAt(_records.Count - 1);
            SaveToDiskLocked();
        }
    }

    public IReadOnlyList<VendorDriverInstallRecord> Records
    {
        get { lock (_recordsGate) return [.. _records]; }
    }

    public bool TryGet(string vendor, string packageId, out VendorDriverInstallOutcome outcome)
    {
        if (_outcomes.TryGetValue(Key(vendor, packageId), out outcome!))
            return true;
        if (TryGetLatestRecord(vendor, packageId, out var rec))
        {
            outcome = new VendorDriverInstallOutcome(
                rec.Vendor,
                rec.PackageId,
                rec.BoundDriverVersionBefore ?? "",
                rec.PackageVersion ?? "",
                rec.SoftPaqExitCode ?? 0,
                rec.RebootRequired,
                rec.TimestampUtc,
                rec.Outcome,
                rec.RebootComponents);
            return true;
        }
        outcome = default!;
        return false;
    }

    public bool TryGetLatestRecord(string vendor, string packageId, out VendorDriverInstallRecord record)
    {
        var key = Key(vendor, packageId);
        lock (_recordsGate)
        {
            foreach (var rec in _records)
            {
                if (string.Equals(Key(rec.Vendor, rec.PackageId), key, StringComparison.OrdinalIgnoreCase))
                {
                    record = rec;
                    return true;
                }
            }
        }
        record = default!;
        return false;
    }

    public bool AnyRestartNeeded => _outcomes.Values.Any(o => o.RebootRequired);

    private void LoadFromDisk()
    {
        try
        {
            if (string.IsNullOrWhiteSpace(_persistPath) || !File.Exists(_persistPath)) return;
            var loaded = JsonSerializer.Deserialize<List<VendorDriverInstallRecord>>(File.ReadAllText(_persistPath), Json);
            if (loaded is null) return;
            lock (_recordsGate)
            {
                _records.Clear();
                _records.AddRange(loaded.Take(MaxRecords));
            }
        }
        catch (Exception ex)
        {
            _log?.Warn($"vendor-driver-installs load failed: {ex.Message}");
        }
    }

    private void SaveToDiskLocked()
    {
        if (string.IsNullOrWhiteSpace(_persistPath)) return;
        try
        {
            var dir = Path.GetDirectoryName(_persistPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = $"{_persistPath}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(_records, Json));
            File.Move(tmp, _persistPath, overwrite: true);
        }
        catch (Exception ex)
        {
            _log?.Warn($"vendor-driver-installs save failed: {ex.Message}");
        }
    }
}

/// <summary>
/// What one PC maker's catalog says about this PC: the newer packages, how many it could compare, or why it couldn't be read.
/// <paramref name="AllPackages"/> (when populated) lists every driver/firmware package for this model and OS, including same-version
/// or not-yet-installed packages so a technician can cleanly reinstall a broken driver.
/// </summary>
public sealed record VendorDriverScan(
    string Vendor,
    IReadOnlyList<VendorDriverUpdate> Updates,
    int Compared,
    string? Problem = null,
    IReadOnlyList<VendorDriverUpdate>? AllPackages = null)
{
    public static VendorDriverScan Failed(string vendor, string problem) => new(vendor, [], 0, problem);
}

/// <summary>One installed device driver: the device's instance ID, the hardware ID its driver matched, the driver's version, and its bound INF.</summary>
public sealed record InstalledDriver(string DeviceId, string HardwareId, string DeviceName, string Version, string? InfName = null);

/// <summary>What the catalogs read from this PC. Each method never throws except on cancellation.</summary>
public interface IDriverInventory
{
    /// <summary>The Windows feature release ("23H2", "24H2"), or "" when unknown.</summary>
    Task<string> ReadDisplayVersionAsync(CancellationToken ct);

    /// <summary>
    /// The file version of <paramref name="path"/> (environment variables like <c>%SystemRoot%</c> are expanded; a directory segment may
    /// hold one <c>*</c> wildcard, and then the newest match counts), or null when there's no such file or it has no version.
    /// </summary>
    Version? ReadFileVersion(string path);

    /// <summary>Installed device drivers, or null when they couldn't be read.</summary>
    Task<IReadOnlyList<InstalledDriver>?> ReadDriversAsync(CancellationToken ct);
}

/// <summary>One PC maker's driver catalog (HP, Lenovo, Dell). It compares the catalog for this model with what's installed.</summary>
public interface IVendorDriverCatalog
{
    /// <summary>The maker's name as shown on the card ("HP").</summary>
    string Vendor { get; }

    /// <summary>Whether this catalog covers <paramref name="system"/>. Offline; never throws.</summary>
    bool CanHandle(BiosSystemIdentity system);

    /// <summary>Reads the catalog and returns the newer packages. Never throws except on cancellation.</summary>
    Task<VendorDriverScan> ScanAsync(BiosSystemIdentity system, IDriverInventory pc, CancellationToken ct);
}

/// <summary>Finds the catalog for this PC's maker and asks it for newer drivers ("Newer from HP" rows on the Drivers card).</summary>
public sealed class VendorDriverUpdates(IBiosSystemProbe probe, IEnumerable<IVendorDriverCatalog> catalogs, IDriverInventory pc, ILogger? log = null)
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(90);
    private readonly IReadOnlyList<IVendorDriverCatalog> _catalogs = [.. catalogs];

    /// <summary>The scan, or null when no catalog covers this PC's maker. Never throws except on cancellation.</summary>
    public async Task<VendorDriverScan?> ScanAsync(CancellationToken ct)
    {
        BiosSystemIdentity system;
        try { system = await probe.ProbeAsync(ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            log?.Warn($"Vendor drivers: couldn't identify this PC: {ex.Message}");
            return null;
        }

        var catalog = _catalogs.FirstOrDefault(c => SafeCanHandle(c, system));
        if (catalog is null) return null;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(Timeout);
        try
        {
            var scan = await catalog.ScanAsync(system, pc, cts.Token).ConfigureAwait(false);
            log?.Info($"Vendor drivers: {catalog.Vendor} compared {scan.Compared}, {scan.Updates.Count} newer{(scan.Problem is null ? "" : $", problem: {scan.Problem}")}");
            return scan;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { return VendorDriverScan.Failed(catalog.Vendor, $"{catalog.Vendor}'s catalog took too long to answer."); }
        catch (Exception ex)
        {
            log?.Warn($"Vendor drivers: {catalog.Vendor} scan failed: {ex.Message}");
            return VendorDriverScan.Failed(catalog.Vendor, $"Couldn't read {catalog.Vendor}'s driver catalog.");
        }
    }

    private static bool SafeCanHandle(IVendorDriverCatalog catalog, BiosSystemIdentity system)
    {
        try { return catalog.CanHandle(system); }
        catch { return false; }
    }
}

/// <summary>Driver and file versions as the catalogs write them ("31.0.101.5594", "10.50.511.2021^", "A05" isn't one).</summary>
public static class DriverVersion
{
    /// <summary>The leading dotted number of <paramref name="text"/> with missing parts as 0, or null when it doesn't start with one.</summary>
    public static Version? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var s = text.Trim();
        var end = 0;
        while (end < s.Length && (char.IsAsciiDigit(s[end]) || s[end] == '.')) end++;
        var parts = s[..end].Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length is 0 or > 4) return null;
        var n = new int[4];
        for (var i = 0; i < parts.Length; i++)
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out n[i])) return null;
        return new Version(n[0], n[1], n[2], n[3]);
    }

    /// <summary>The version as four parts, so "1.2" and "1.2.0.0" compare equal.</summary>
    public static Version Normalize(Version v) => new(v.Major, v.Minor, Math.Max(0, v.Build), Math.Max(0, v.Revision));

    /// <summary>Shown on the card: "31.0.101.5594", or "1.2" for 1.2.0.0.</summary>
    public static string Format(Version v)
    {
        var n = Normalize(v);
        return n.Revision != 0 ? n.ToString(4) : n.Build != 0 ? n.ToString(3) : n.ToString(2);
    }
}
