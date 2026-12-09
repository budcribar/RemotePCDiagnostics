using System.Globalization;
using System.Text.RegularExpressions;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>Standardized per-package verification outcomes for vendor driver installs.</summary>
public static class VendorDriverOutcomes
{
    public const string Updated = "updated";
    public const string Partial = "partial";
    public const string AlreadyCurrent = "already_current";
    public const string StagedNoDevice = "staged_no_device";
    public const string Failed = "failed";
    public const string Unknown = "unknown";
}

/// <summary>Per-INF install telemetry extracted from <c>setupapi.dev.log</c> and/or direct <c>pnputil</c> execution.</summary>
public sealed record VendorInfInstallResult(
    string InfName,
    string? PublishedInf,
    string? DriverVersion,
    string? ImportOutcome,
    int? ExitCode,
    bool DeviceUpdated,
    bool NoDevicesUpdated,
    bool RebootRequired,
    string? DeviceId = null,
    string? ComponentLabel = null,
    string? PreviousInf = null,
    string? NewInf = null,
    string? PreviousVersion = null,
    string? NewVersion = null);

/// <summary>One <c>pnputil.exe</c> invocation recorded by RPCD during staging/install.</summary>
public sealed record VendorPnpUtilCall(string Arguments, int ExitCode);

/// <summary>A present PnP device whose bound driver INF or version changed across a vendor driver install.</summary>
public sealed record BoundDriverChange(
    string DeviceId,
    string DeviceName,
    string? PreviousInf,
    string? NewInf,
    string? PreviousVersion,
    string? NewVersion);

/// <summary>Full per-SoftPaq / per-package install audit record persisted across restarts and exposed via <c>lookup_driver</c>.</summary>
public sealed record VendorDriverInstallRecord(
    DateTimeOffset TimestampUtc,
    string Vendor,
    string PackageId,
    string Title,
    string DownloadUrl,
    bool DownloadOk,
    long StagedBytes,
    bool SignatureVerified,
    string? Sha256,
    bool HashVerified,
    int? SoftPaqExitCode,
    string? Method,
    string Outcome,
    string OutcomeReason,
    bool RebootRequired,
    IReadOnlyList<string> RebootComponents,
    IReadOnlyList<VendorPnpUtilCall> PnpUtilCalls,
    IReadOnlyList<VendorInfInstallResult> InfResults,
    IReadOnlyList<BoundDriverChange> BoundChanges,
    string? BoundDriverInfBefore = null,
    string? BoundDriverVersionBefore = null,
    string? PackageVersion = null);

/// <summary>Combined classification result from per-INF setupapi analysis and before/after bound-driver diffing.</summary>
public sealed record VendorDriverVerificationSummary(
    string Outcome,
    string Reason,
    bool RebootRequired,
    IReadOnlyList<string> RebootComponents,
    IReadOnlyList<VendorInfInstallResult> InfResults,
    IReadOnlyList<BoundDriverChange> BoundChanges);

/// <summary>
/// Parses Windows <c>setupapi.dev.log</c> sections written during a vendor driver install, diffs before/after bound PnP drivers,
/// and classifies each package honestly (<see cref="VendorDriverOutcomes"/>) so no-op or partial installs are never misreported as updated.
/// </summary>
public static partial class VendorDriverSetupApiAnalyzer
{
    [GeneratedRegex(@"Driver\s+INF\s*[-:]\s*([^\s(]+?\.inf)(?:\s*\((oem\d+\.inf)\))?", RegexOptions.IgnoreCase)]
    private static partial Regex DriverInfRegex();

    [GeneratedRegex(@"Driver\s+Version\s*[-:]\s*([^\r\n]+)", RegexOptions.IgnoreCase)]
    private static partial Regex DriverVersionRegex();

    [GeneratedRegex(@"Outcome\s*[-:]\s*(Already\s+Imported|Imported)", RegexOptions.IgnoreCase)]
    private static partial Regex ImportOutcomeRegex();

    [GeneratedRegex(@"Exit\s+status:\s*(SUCCESS|FAILURE)(?:\s*\(\s*0x([0-9a-fA-F]+)\s*\))?", RegexOptions.IgnoreCase)]
    private static partial Regex ExitStatusRegex();

    [GeneratedRegex(@"Installing\s+best\s+driver\s*\((oem\d+\.inf)\)", RegexOptions.IgnoreCase)]
    private static partial Regex BestDriverRegex();

    [GeneratedRegex(@"\b(oem\d+\.inf)\b", RegexOptions.IgnoreCase)]
    private static partial Regex OemInfRegex();

    [GeneratedRegex(@"([A-Za-z0-9_.\-]+\.inf)\b", RegexOptions.IgnoreCase)]
    private static partial Regex AnyInfRegex();

    [GeneratedRegex(@"(?:PCI|USB|HDAUDIO|ACPI|HID|BTH|BTHENUM|SWD|ROOT|STORAGE|DISPLAY|SCSI)\\[^\s\]]+", RegexOptions.IgnoreCase)]
    private static partial Regex DeviceIdRegex();

    [GeneratedRegex(@"from\s+(oem\d+\.inf)\s+to\s+(oem\d+\.inf)", RegexOptions.IgnoreCase)]
    private static partial Regex SwitchedInfRegex();

    [GeneratedRegex(@"exit\(\s*0x([0-9a-fA-F]+)\s*\)", RegexOptions.IgnoreCase)]
    private static partial Regex InnerExitHexRegex();

    /// <summary>Maps well-known OEM driver INF names to technician-friendly component labels.</summary>
    public static string FriendlyComponentName(string infName)
    {
        var baseName = Path.GetFileName(infName ?? "").Trim();
        return baseName.ToLowerInvariant() switch
        {
            "dal.inf" => "Intel DAL component",
            "heci.inf" => "ME interface",
            "lms.inf" => "Intel LMS component",
            "mewmiprov.inf" => "Intel ME WMI Provider",
            "wiman_wlan_extension.inf" => "Intel Wi-Fi extension",
            "ibtusb.inf" => "Intel Bluetooth",
            "netwtw6e.inf" or "netwtw08.inf" or "netwtw10.inf" or "netwtw12.inf" or "netwtw14.inf" => "Intel Wi-Fi",
            "synawudfbiousbuwpsvc.inf" => "Synaptics Fingerprint",
            _ => baseName.Length > 0 ? baseName : "driver component",
        };
    }

    /// <summary>
    /// Parses all <c>&gt;&gt;&gt; [...]</c> install sections from a <c>setupapi.dev.log</c> excerpt (typically the bytes appended
    /// during a single package run) into one merged <see cref="VendorInfInstallResult"/> per INF.
    /// </summary>
    public static IReadOnlyList<VendorInfInstallResult> ParseSections(string? setupApiDeltaText)
    {
        if (string.IsNullOrWhiteSpace(setupApiDeltaText))
            return [];

        var rawSections = SplitSections(setupApiDeltaText);
        var parsed = new List<VendorInfInstallResult>();
        foreach (var sec in rawSections)
        {
            if (ParseSingleSection(sec) is { } inf)
                parsed.Add(inf);
        }
        return MergeByInf(parsed);
    }

    private static List<List<string>> SplitSections(string text)
    {
        var sections = new List<List<string>>();
        var current = new List<string>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var trimmed = line.TrimStart();
            if (trimmed.StartsWith(">>>  [", StringComparison.Ordinal) || trimmed.StartsWith(">>> [", StringComparison.Ordinal))
            {
                if (current.Count > 0)
                {
                    sections.Add(current);
                    current = [];
                }
            }
            if (current.Count > 0 || trimmed.StartsWith(">>>", StringComparison.Ordinal))
                current.Add(line);
            if (trimmed.StartsWith("<<<  [Exit status:", StringComparison.Ordinal)
                || trimmed.StartsWith("<<< [Exit status:", StringComparison.Ordinal))
            {
                if (current.Count > 0)
                {
                    sections.Add(current);
                    current = [];
                }
            }
        }
        if (current.Count > 0)
            sections.Add(current);

        // If caller passed a snippet without >>> headers, still parse it as a single block.
        if (sections.Count == 0 && !string.IsNullOrWhiteSpace(text))
            sections.Add([.. text.Split('\n').Select(l => l.TrimEnd('\r'))]);
        return sections;
    }

    private static VendorInfInstallResult? ParseSingleSection(List<string> lines)
    {
        if (lines.Count == 0) return null;

        string? infName = null;
        string? publishedInf = null;
        string? driverVersion = null;
        string? importOutcome = null;
        int? exitCode = null;
        string? deviceId = null;
        string? previousInf = null;
        string? newInf = null;
        var hasDeviceUpdatedSignal = false;
        var hasNoDevicesUpdatedSignal = false;
        var hasRebootSignal = false;
        var hasSuccessStatus = false;

        foreach (var line in lines)
        {
            if (VendorDriverInstaller.ContainsSetupApiRebootMarker(line))
                hasRebootSignal = true;

            var infMatch = DriverInfRegex().Match(line);
            if (infMatch.Success)
            {
                infName ??= Path.GetFileName(infMatch.Groups[1].Value.Trim());
                if (infMatch.Groups[2].Success)
                    publishedInf ??= infMatch.Groups[2].Value.Trim().ToLowerInvariant();
            }

            var verMatch = DriverVersionRegex().Match(line);
            if (verMatch.Success)
                driverVersion ??= verMatch.Groups[1].Value.Trim();

            var outcomeMatch = ImportOutcomeRegex().Match(line);
            if (outcomeMatch.Success)
                importOutcome = outcomeMatch.Groups[1].Value.Contains("Already", StringComparison.OrdinalIgnoreCase)
                    ? "Already Imported"
                    : "Imported";

            var swMatch = SwitchedInfRegex().Match(line);
            if (swMatch.Success)
            {
                previousInf ??= swMatch.Groups[1].Value.ToLowerInvariant();
                newInf = swMatch.Groups[2].Value.ToLowerInvariant();
                publishedInf ??= newInf;
                hasDeviceUpdatedSignal = true;
            }

            var bestMatch = BestDriverRegex().Match(line);
            if (bestMatch.Success)
            {
                newInf = bestMatch.Groups[1].Value.ToLowerInvariant();
                publishedInf ??= newInf;
                hasDeviceUpdatedSignal = true;
            }

            if (line.Contains("Device Updated: true", StringComparison.OrdinalIgnoreCase))
                hasDeviceUpdatedSignal = true;

            if (line.Contains("No devices were updated", StringComparison.OrdinalIgnoreCase)
                || line.Contains("No better matching drivers found", StringComparison.OrdinalIgnoreCase)
                || line.Contains("Device does not need an update", StringComparison.OrdinalIgnoreCase)
                || line.Contains("Unable to find any matching devices", StringComparison.OrdinalIgnoreCase)
                || line.Contains("Device Updated: false", StringComparison.OrdinalIgnoreCase))
            {
                hasNoDevicesUpdatedSignal = true;
            }

            if (deviceId is null)
            {
                var devMatch = DeviceIdRegex().Match(line);
                if (devMatch.Success)
                    deviceId = devMatch.Value.TrimEnd(']', ')', ',', '.');
            }

            var exitMatch = ExitStatusRegex().Match(line);
            if (exitMatch.Success)
            {
                if (exitMatch.Groups[1].Value.Equals("SUCCESS", StringComparison.OrdinalIgnoreCase))
                {
                    hasSuccessStatus = true;
                    exitCode = 0;
                }
                else if (exitMatch.Groups[2].Success
                    && int.TryParse(exitMatch.Groups[2].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var hexCode))
                {
                    exitCode = hexCode;
                    if (hexCode == VendorDriverInstaller.PnpUtilNoDevicesUpdated)
                        hasNoDevicesUpdatedSignal = true;
                }
            }

            var innerHex = InnerExitHexRegex().Match(line);
            if (innerHex.Success
                && int.TryParse(innerHex.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var innerCode))
            {
                if (innerCode == VendorDriverInstaller.PnpUtilNoDevicesUpdated)
                    hasNoDevicesUpdatedSignal = true;
                else if (innerCode is 0xbc2 or 0xbc3)
                {
                    hasRebootSignal = true;
                    hasDeviceUpdatedSignal = true;
                }
            }

            // Fallback INF detection on header or path lines (e.g. C:\SWSetup\sp173746\...\dal.inf or oem81.inf).
            if (infName is null)
            {
                foreach (Match m in AnyInfRegex().Matches(line))
                {
                    var candidate = m.Groups[1].Value;
                    if (VendorDriverInstaller.IsOemPublishedInf(candidate))
                    {
                        publishedInf ??= candidate.ToLowerInvariant();
                    }
                    else
                    {
                        infName = candidate;
                        break;
                    }
                }
            }
            else if (publishedInf is null)
            {
                var oemMatch = OemInfRegex().Match(line);
                if (oemMatch.Success)
                    publishedInf = oemMatch.Groups[1].Value.ToLowerInvariant();
            }
        }

        // Ignore sections that aren't driver INF install/import sections at all.
        if (infName is null && publishedInf is null && importOutcome is null && !hasDeviceUpdatedSignal && !hasNoDevicesUpdatedSignal)
            return null;

        var effectiveInf = infName ?? publishedInf ?? "unknown.inf";
        var deviceUpdated = hasDeviceUpdatedSignal && !hasNoDevicesUpdatedSignal;
        if (!deviceUpdated && !hasNoDevicesUpdatedSignal && hasSuccessStatus && (newInf is not null || hasRebootSignal))
            deviceUpdated = true;

        if (hasRebootSignal && exitCode is null or 0 && deviceUpdated)
            exitCode = 3010;

        return new VendorInfInstallResult(
            InfName: effectiveInf,
            PublishedInf: publishedInf,
            DriverVersion: driverVersion,
            ImportOutcome: importOutcome,
            ExitCode: exitCode,
            DeviceUpdated: deviceUpdated,
            NoDevicesUpdated: hasNoDevicesUpdatedSignal && !deviceUpdated,
            RebootRequired: hasRebootSignal,
            DeviceId: deviceId,
            ComponentLabel: FriendlyComponentName(effectiveInf),
            PreviousInf: previousInf,
            NewInf: newInf ?? (deviceUpdated ? publishedInf : null));
    }

    private static List<VendorInfInstallResult> MergeByInf(List<VendorInfInstallResult> items)
    {
        var merged = new List<VendorInfInstallResult>();

        foreach (var item in items)
        {
            var idx = -1;
            if (!string.IsNullOrWhiteSpace(item.PublishedInf))
            {
                // Primary key: published oem*.inf so multi-variant packages (e.g. FMP/GAP/GFP/HRP ibtusb.inf)
                // keep one entry per published oem*.inf instead of collapsing into the first variant.
                idx = merged.FindIndex(existing =>
                    string.Equals(existing.PublishedInf, item.PublishedInf, StringComparison.OrdinalIgnoreCase));

                if (idx < 0 && !VendorDriverInstaller.IsOemPublishedInf(item.InfName))
                {
                    // Merge with an earlier section for the same original INF only if that section had no PublishedInf yet.
                    idx = merged.FindIndex(existing =>
                        string.IsNullOrWhiteSpace(existing.PublishedInf)
                        && string.Equals(existing.InfName, item.InfName, StringComparison.OrdinalIgnoreCase));
                }
            }
            else if (!VendorDriverInstaller.IsOemPublishedInf(item.InfName))
            {
                if (!string.IsNullOrWhiteSpace(item.DeviceId))
                {
                    idx = merged.FindIndex(existing =>
                        string.Equals(existing.InfName, item.InfName, StringComparison.OrdinalIgnoreCase)
                        && string.Equals(existing.DeviceId, item.DeviceId, StringComparison.OrdinalIgnoreCase));
                }
                if (idx < 0)
                {
                    idx = merged.FindIndex(existing =>
                        string.Equals(existing.InfName, item.InfName, StringComparison.OrdinalIgnoreCase));
                }
            }

            if (idx < 0)
            {
                merged.Add(item);
            }
            else
            {
                var prev = merged[idx];
                var bestInf = !VendorDriverInstaller.IsOemPublishedInf(prev.InfName) ? prev.InfName : item.InfName;
                var updated = prev.DeviceUpdated || item.DeviceUpdated;
                var noUpdate = !updated && (prev.NoDevicesUpdated || item.NoDevicesUpdated);
                int? exitCode;
                if (updated)
                    exitCode = item.ExitCode ?? prev.ExitCode;
                else if (item.NoDevicesUpdated && item.ExitCode is not null and not 0)
                    exitCode = item.ExitCode;
                else
                    exitCode = prev.ExitCode ?? item.ExitCode;

                merged[idx] = prev with
                {
                    InfName = bestInf,
                    PublishedInf = prev.PublishedInf ?? item.PublishedInf,
                    DriverVersion = prev.DriverVersion ?? item.DriverVersion,
                    ImportOutcome = prev.ImportOutcome ?? item.ImportOutcome,
                    ExitCode = exitCode,
                    DeviceUpdated = updated,
                    NoDevicesUpdated = noUpdate,
                    RebootRequired = prev.RebootRequired || item.RebootRequired,
                    DeviceId = prev.DeviceId ?? item.DeviceId,
                    ComponentLabel = FriendlyComponentName(bestInf),
                    PreviousInf = prev.PreviousInf ?? item.PreviousInf,
                    NewInf = item.NewInf ?? prev.NewInf,
                    PreviousVersion = prev.PreviousVersion ?? item.PreviousVersion,
                    NewVersion = item.NewVersion ?? prev.NewVersion,
                };
            }
        }
        return merged;
    }

    /// <summary>Computes present PnP devices whose bound driver INF or version changed between before and after snapshots.</summary>
    public static IReadOnlyList<BoundDriverChange> DiffBoundDrivers(
        IReadOnlyList<InstalledDriver>? before,
        IReadOnlyList<InstalledDriver>? after)
    {
        if (before is null || after is null)
            return [];

        var beforeById = new Dictionary<string, InstalledDriver>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in before)
        {
            if (!string.IsNullOrWhiteSpace(d.DeviceId))
                beforeById[d.DeviceId] = d;
        }

        var changes = new List<BoundDriverChange>();
        foreach (var curr in after)
        {
            if (string.IsNullOrWhiteSpace(curr.DeviceId)) continue;
            if (!beforeById.TryGetValue(curr.DeviceId, out var prev))
            {
                if (!string.IsNullOrWhiteSpace(curr.Version) || !string.IsNullOrWhiteSpace(curr.InfName))
                    changes.Add(new(curr.DeviceId, curr.DeviceName, null, curr.InfName, null, curr.Version));
                continue;
            }
            var infChanged = !string.IsNullOrWhiteSpace(curr.InfName)
                && !string.Equals(prev.InfName ?? "", curr.InfName, StringComparison.OrdinalIgnoreCase);
            var verChanged = !string.IsNullOrWhiteSpace(curr.Version)
                && !string.Equals(prev.Version ?? "", curr.Version, StringComparison.OrdinalIgnoreCase);
            if (infChanged || verChanged)
            {
                changes.Add(new(curr.DeviceId, string.IsNullOrWhiteSpace(curr.DeviceName) ? prev.DeviceName : curr.DeviceName,
                    prev.InfName, curr.InfName, prev.Version, curr.Version));
            }
        }
        return changes;
    }

    /// <summary>
    /// Classifies a package install from its per-INF setupapi results, bound-driver diff, installer exit code, and reboot signals.
    /// When <paramref name="presentDrivers"/> or <paramref name="boundDriverInfBefore"/> is provided, multi-variant packages whose
    /// present device's INF was already current (even if sibling model INFs were newly staged) classify as <see cref="VendorDriverOutcomes.AlreadyCurrent"/>.
    /// </summary>
    public static VendorDriverVerificationSummary Classify(
        IReadOnlyList<VendorInfInstallResult> infResults,
        IReadOnlyList<BoundDriverChange> boundChanges,
        int installerExitCode,
        bool exitCodeRebootRequired,
        bool pendingRegistryReboot,
        bool installerSucceeded,
        string? failureReason = null,
        IReadOnlyList<InstalledDriver>? presentDrivers = null,
        string? boundDriverInfBefore = null)
    {
        var rebootComponents = infResults
            .Where(r => r.RebootRequired)
            .Select(r => string.IsNullOrWhiteSpace(r.ComponentLabel) ? FriendlyComponentName(r.InfName) : r.ComponentLabel!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var anyReboot = exitCodeRebootRequired || pendingRegistryReboot || rebootComponents.Count > 0;

        if (!installerSucceeded)
        {
            var reason = string.IsNullOrWhiteSpace(failureReason)
                ? $"installer exited with code {installerExitCode}"
                : failureReason;
            return new(VendorDriverOutcomes.Failed, reason, anyReboot, rebootComponents, infResults, boundChanges);
        }

        // Enrich INF entries with matching bound-driver changes when available.
        var enriched = infResults.ToList();
        var matchedBoundIndices = new HashSet<int>();
        for (var i = 0; i < enriched.Count; i++)
        {
            var inf = enriched[i];
            for (var j = 0; j < boundChanges.Count; j++)
            {
                var bc = boundChanges[j];
                var matchesInf = (!string.IsNullOrWhiteSpace(inf.PublishedInf) && string.Equals(bc.NewInf, inf.PublishedInf, StringComparison.OrdinalIgnoreCase))
                    || (!string.IsNullOrWhiteSpace(inf.DeviceId) && string.Equals(bc.DeviceId, inf.DeviceId, StringComparison.OrdinalIgnoreCase));
                if (!matchesInf) continue;
                matchedBoundIndices.Add(j);
                enriched[i] = inf with
                {
                    DeviceUpdated = true,
                    NoDevicesUpdated = false,
                    PreviousInf = inf.PreviousInf ?? bc.PreviousInf,
                    NewInf = bc.NewInf ?? inf.NewInf,
                    PreviousVersion = inf.PreviousVersion ?? bc.PreviousVersion,
                    NewVersion = bc.NewVersion ?? inf.NewVersion,
                };
                break;
            }
        }

        var updatedInfs = enriched.Where(r => r.DeviceUpdated).ToList();
        var unchangedInfs = enriched.Where(r => r.NoDevicesUpdated && !r.DeviceUpdated).ToList();
        var extraBoundChanges = boundChanges.Where((_, idx) => !matchedBoundIndices.Contains(idx)).ToList();
        var hasAnyUpdate = updatedInfs.Count > 0 || extraBoundChanges.Count > 0;

        if (hasAnyUpdate && unchangedInfs.Count > 0)
        {
            var parts = new List<string>();
            foreach (var u in updatedInfs.Take(3))
                parts.Add(FormatUpdatedInf(u));
            if (updatedInfs.Count > 3) parts.Add($"+{updatedInfs.Count - 3} more updated");
            foreach (var bc in extraBoundChanges.Take(3))
                parts.Add(FormatBoundChange(bc));
            foreach (var unch in unchangedInfs.Take(3))
                parts.Add(FormatUnchangedInf(unch));
            if (unchangedInfs.Count > 3) parts.Add($"+{unchangedInfs.Count - 3} more unchanged");
            return new(VendorDriverOutcomes.Partial, string.Join("; ", parts), anyReboot, rebootComponents, enriched, boundChanges);
        }

        if (hasAnyUpdate)
        {
            var parts = new List<string>();
            foreach (var u in updatedInfs.Take(4))
                parts.Add(FormatUpdatedInf(u));
            if (updatedInfs.Count > 4) parts.Add($"+{updatedInfs.Count - 4} more updated");
            foreach (var bc in extraBoundChanges.Take(4))
                parts.Add(FormatBoundChange(bc));
            return new(VendorDriverOutcomes.Updated, string.Join("; ", parts), anyReboot, rebootComponents, enriched, boundChanges);
        }

        if (enriched.Count > 0)
        {
            var presentBoundInfs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(boundDriverInfBefore))
                presentBoundInfs.Add(boundDriverInfBefore.Trim());
            if (presentDrivers is not null)
            {
                foreach (var d in presentDrivers)
                    if (!string.IsNullOrWhiteSpace(d.InfName))
                        presentBoundInfs.Add(d.InfName.Trim());
            }

            // Identify INFs in this package that actually match a present device on this PC (bound oem*.inf or DeviceId matched in setupapi).
            var matchedPresentInfs = enriched.Where(r =>
                (!string.IsNullOrWhiteSpace(r.PublishedInf) && presentBoundInfs.Contains(r.PublishedInf))
                || !string.IsNullOrWhiteSpace(r.DeviceId))
                .ToList();

            var newlyImported = enriched.Any(r => string.Equals(r.ImportOutcome, "Imported", StringComparison.OrdinalIgnoreCase));
            var allAlreadyOrNoChange = enriched.All(r =>
                r.NoDevicesUpdated || string.Equals(r.ImportOutcome, "Already Imported", StringComparison.OrdinalIgnoreCase));

            if (matchedPresentInfs.Count > 0)
            {
                var summaryParts = matchedPresentInfs.Take(3).Select(FormatUnchangedInf).ToList();
                if (matchedPresentInfs.Count > 3)
                    summaryParts.Add($"+{matchedPresentInfs.Count - 3} more unchanged");
                var otherCount = enriched.Count - matchedPresentInfs.Count;
                if (otherCount > 0)
                {
                    var otherStaged = enriched.Except(matchedPresentInfs).Count(r => string.Equals(r.ImportOutcome, "Imported", StringComparison.OrdinalIgnoreCase));
                    summaryParts.Add(otherStaged > 0
                        ? $"{otherStaged} other model INF(s) staged"
                        : $"{otherCount} other variant INF(s) had no matching device");
                }
                return new(VendorDriverOutcomes.AlreadyCurrent,
                    $"already current ({string.Join("; ", summaryParts)}; no devices were updated)",
                    anyReboot, rebootComponents, enriched, boundChanges);
            }

            if (newlyImported && enriched.Any(r => r.NoDevicesUpdated))
            {
                var staged = enriched.Where(r => string.Equals(r.ImportOutcome, "Imported", StringComparison.OrdinalIgnoreCase)).ToList();
                var list = staged.Count > 0 ? staged : enriched;
                string summary;
                if (list.Count <= 3)
                {
                    var names = string.Join(", ", list.Select(r => r.PublishedInf is not null ? $"{r.InfName} ({r.PublishedInf})" : r.InfName));
                    summary = $"added to driver store ({names}), but no present device uses it";
                }
                else
                {
                    var sample = string.Join(", ", list.Take(2).Select(r => r.PublishedInf is not null ? $"{r.InfName} ({r.PublishedInf})" : r.InfName));
                    summary = $"{list.Count} INFs staged to driver store ({sample}, +{list.Count - 2} more), none used by a present device";
                }
                return new(VendorDriverOutcomes.StagedNoDevice, summary, anyReboot, rebootComponents, enriched, boundChanges);
            }

            if (allAlreadyOrNoChange)
            {
                var parts = enriched.Take(3).Select(FormatUnchangedInf).ToList();
                if (enriched.Count > 3) parts.Add($"+{enriched.Count - 3} more unchanged");
                return new(VendorDriverOutcomes.AlreadyCurrent,
                    $"already current ({string.Join("; ", parts)}; no devices were updated)",
                    anyReboot, rebootComponents, enriched, boundChanges);
            }
        }

        return new(VendorDriverOutcomes.Unknown,
            $"installer exited {installerExitCode}, but no INF install outcome was found in setupapi.dev.log and no bound device driver changed",
            anyReboot, rebootComponents, enriched, boundChanges);
    }

    private static string FormatUpdatedInf(VendorInfInstallResult u)
    {
        var label = string.IsNullOrWhiteSpace(u.ComponentLabel) ? FriendlyComponentName(u.InfName) : u.ComponentLabel!;
        var detail = u.PreviousInf is not null && u.NewInf is not null && !string.Equals(u.PreviousInf, u.NewInf, StringComparison.OrdinalIgnoreCase)
            ? $"{u.PreviousInf} → {u.NewInf}"
            : u.PreviousVersion is not null && u.NewVersion is not null && !string.Equals(u.PreviousVersion, u.NewVersion, StringComparison.OrdinalIgnoreCase)
                ? $"{u.PreviousVersion} → {u.NewVersion}"
                : u.PublishedInf ?? u.InfName;
        return $"{label} updated ({detail})";
    }

    private static string FormatUnchangedInf(VendorInfInstallResult u)
    {
        var label = string.IsNullOrWhiteSpace(u.ComponentLabel) ? FriendlyComponentName(u.InfName) : u.ComponentLabel!;
        var detail = string.Join(" ", new[] { u.PublishedInf, ShortDriverVer(u.DriverVersion) }.Where(s => !string.IsNullOrWhiteSpace(s)));
        return detail.Length > 0 ? $"{label} unchanged ({detail})" : $"{label} unchanged";
    }

    private static string FormatBoundChange(BoundDriverChange bc)
    {
        var before = string.Join(" ", new[] { bc.PreviousInf, bc.PreviousVersion }.Where(s => !string.IsNullOrWhiteSpace(s)));
        var after = string.Join(" ", new[] { bc.NewInf, bc.NewVersion }.Where(s => !string.IsNullOrWhiteSpace(s)));
        var arrow = before.Length > 0 && after.Length > 0 ? $"{before} → {after}" : after;
        return $"{bc.DeviceName} updated ({arrow})";
    }

    private static string? ShortDriverVer(string? driverVersion)
    {
        if (string.IsNullOrWhiteSpace(driverVersion)) return null;
        var comma = driverVersion.IndexOf(',');
        return comma >= 0 && comma + 1 < driverVersion.Length ? driverVersion[(comma + 1)..].Trim() : driverVersion.Trim();
    }
}
