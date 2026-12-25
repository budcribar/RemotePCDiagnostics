using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>One update Windows Update offers this PC and hasn't installed. <see cref="Id"/> is its Windows Update ID.</summary>
public sealed record PendingUpdate(
    string Id, string Title, string Kb, bool Driver, string Category, long SizeBytes, bool Downloaded, bool MayNeedRestart,
    string Severity, string DriverModel);

/// <summary>One raw entry from Windows Update's local installation history (<c>IUpdateSearcher.QueryHistory</c>).</summary>
public sealed record UpdateHistoryEntry(
    string Id, string Title, DateTimeOffset Date, int Operation, int ResultCode, int HResult);

/// <summary>A Windows Update installation whose most recent attempt failed within the history window.</summary>
public sealed record FailedUpdate(
    string Id, string Title, DateTimeOffset LastFailed, int HResult, int FailedAttempts,
    IReadOnlyList<string>? RunningProcesses = null);

/// <summary>The updates waiting on this PC, whether Windows waits for a restart, and any recently failed updates.</summary>
public sealed record PendingUpdateList(
    IReadOnlyList<PendingUpdate> Updates,
    bool RebootRequired,
    IReadOnlyList<FailedUpdate>? FailedUpdates = null,
    IReadOnlyList<string>? RebootReasons = null,
    bool CheckedOnline = false,
    DateTimeOffset? CheckedAt = null)
{
    /// <summary>When the online answer came, for "Windows Update was checked online …": "just now" or "5 minutes ago".</summary>
    public string CheckedAgo(DateTimeOffset? now = null)
    {
        var minutes = CheckedAt is { } at ? (int)((now ?? DateTimeOffset.UtcNow) - at).TotalMinutes : 0;
        return minutes < 1 ? "just now" : minutes == 1 ? "1 minute ago" : $"{minutes} minutes ago";
    }
}

/// <summary>
/// Reads pending updates and recent failed update history directly from Windows Update Agent's local COM cache
/// (<c>Microsoft.Update.Session</c>, <c>Online = false</c>) without spawning PowerShell or going online.
/// Each pending update gets its own Install button; the cards keep the button that checks online and installs everything.
/// </summary>
public static class PendingUpdates
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);
    /// <summary>How long the Device drivers check waits for Windows Update's online driver search before falling back to the local cache.</summary>
    public static readonly TimeSpan OnlineTimeout = TimeSpan.FromSeconds(15);
    /// <summary>How long a search nobody waits for any more may still take. Windows can't stop it, so its answer is kept for the next check.</summary>
    private static readonly TimeSpan OnlineSearchLimit = TimeSpan.FromMinutes(5);
    /// <summary>How long a successful online Windows Update driver search is reused in memory before querying Windows Update again.</summary>
    public static readonly TimeSpan OnlineDriverCacheFor = TimeSpan.FromMinutes(15);
    /// <summary>Online search for driver updates only (what "Check & install driver updates" installs).</summary>
    public const string OnlineDriverCriteria = "IsInstalled=0 and Type='Driver' and IsHidden=0";
    /// <summary>The Programs and Device drivers checks both ask; one answer serves both when they run together.</summary>
    public static readonly TimeSpan CacheFor = TimeSpan.FromSeconds(60);
    public const int MaxRows = 50;
    public const int MaxHistoryEntries = 100;
    public const int FailedHistoryDays = 30;
    public const int RepeatFailureCount = 3;
    public const int OperationInstallation = 1;
    public const int ResultCodeFailed = 4;
    public const string SoftwareCardId = "pending-updates", DriverCardId = "pending-driver-updates", FailedCardId = "failed-updates";

    private static readonly object Gate = new();
    private static Task<PendingUpdateList?>? _read;
    private static readonly OnlineDriverSearch OnlineDrivers = new(OnlineDriverCacheFor);

    /// <summary>Forget the cached lists (after an install changed them).</summary>
    public static void Invalidate()
    {
        lock (Gate) _read = null;
        OnlineDrivers.Invalidate();
    }

    /// <summary>True while an online driver search is still going, also after the check that began it stopped waiting.</summary>
    public static bool IsSearchingOnline => OnlineDrivers.IsSearching;

    /// <summary>The pending updates and recent failed update history, or null when Windows couldn't be asked. Coalesces concurrent
    /// in-flight reads without caching completed results across refreshes, so out-of-process modules immediately see updates installed
    /// by RemediationService.</summary>
    public static Task<PendingUpdateList?> ReadAsync(SystemCommandRunner commands, CancellationToken ct)
    {
        if (commands.IsScripted || !OperatingSystem.IsWindows())
            return Task.FromResult<PendingUpdateList?>(null);

        lock (Gate)
        {
            if (_read is { IsCompleted: false }) return _read;
            return _read = ReadOnceWindowsAsync(ct);
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task<PendingUpdateList?> ReadOnceWindowsAsync(CancellationToken ct)
    {
        try
        {
            // Waits behind an online driver search (which fills the same cache) instead of giving up on it.
            var list = await Session.AgentWindowsUpdate.RunSerializedSearchAsync(() => ReadWindows(DateTimeOffset.UtcNow, online: false), Timeout, ct,
                gateWait: OnlineTimeout + Timeout).ConfigureAwait(false);
            return list;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return null; }
    }

    /// <summary>
    /// Asks Windows Update online for driver updates (the Device drivers check), so the card doesn't depend on when Windows last checked.
    /// Coalesces concurrent searches and caches successful answers for <see cref="OnlineDriverCacheFor"/> (cleared by <see cref="Invalidate"/>).
    /// Null when it couldn't be asked in <see cref="OnlineTimeout"/> (offline, Windows Update off or busy): callers fall back to
    /// <see cref="ReadAsync"/>. A search that takes longer goes on, and its answer is there for the next check. The list holds driver updates only and no failed history.
    /// </summary>
    /// <param name="wait">How long to wait for the answer; <see cref="OnlineTimeout"/> when null.</param>
    public static Task<PendingUpdateList?> ReadDriversOnlineAsync(SystemCommandRunner commands, CancellationToken ct, TimeSpan? wait = null)
    {
        if (commands.IsScripted || !OperatingSystem.IsWindows()) return Task.FromResult<PendingUpdateList?>(null);
        return OnlineDrivers.ReadAsync(
            () => Session.AgentWindowsUpdate.RunSerializedSearchAsync(
                () => OperatingSystem.IsWindows() ? ReadWindows(DateTimeOffset.UtcNow, online: true) : null, OnlineSearchLimit, CancellationToken.None,
                gateWait: OnlineTimeout),
            wait ?? OnlineTimeout,
            ct);
    }

    /// <summary>One online search at a time, shared by every caller, and its answer kept for <paramref name="ttl"/>.</summary>
    internal sealed class OnlineDriverSearch(TimeSpan ttl)
    {
        private readonly Lock _gate = new();
        private Task<PendingUpdateList?>? _inFlight;
        private PendingUpdateList? _kept;
        private long _keptAt;

        public bool IsSearching { get { lock (_gate) return _inFlight is not null; } }

        public void Invalidate()
        {
            lock (_gate)
            {
                _inFlight = null;
                _kept = null;
            }
        }

        /// <summary>The kept answer, or the search's when it comes within <paramref name="wait"/>, else null.</summary>
        public async Task<PendingUpdateList?> ReadAsync(Func<Task<PendingUpdateList?>> search, TimeSpan wait, CancellationToken ct)
        {
            Task<PendingUpdateList?> shared;
            TaskCompletionSource<PendingUpdateList?>? owner = null;
            lock (_gate)
            {
                if (_kept is { } kept && Environment.TickCount64 - _keptAt < ttl.TotalMilliseconds) return kept;
                if (_inFlight is null)
                {
                    owner = new TaskCompletionSource<PendingUpdateList?>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _inFlight = owner.Task;
                }
                shared = _inFlight;
            }
            if (owner is not null) _ = RunAsync(owner, search);
            try { return await shared.WaitAsync(wait, ct).ConfigureAwait(false); }
            catch (TimeoutException) { return null; }
        }

        /// <summary>The one search behind every caller. No caller's timeout or cancellation ends it: a late answer is still kept.</summary>
        private async Task RunAsync(TaskCompletionSource<PendingUpdateList?> owner, Func<Task<PendingUpdateList?>> search)
        {
            PendingUpdateList? result = null;
            try { result = await search().ConfigureAwait(false); }
            catch (Exception) { /* couldn't be asked: null, and the next check tries again */ }
            if (result is not null) result = result with { CheckedAt = DateTimeOffset.UtcNow };
            lock (_gate)
            {
                // Not kept when Invalidate() was called meanwhile: something was installed since the search began.
                if (ReferenceEquals(_inFlight, owner.Task))
                {
                    _inFlight = null;
                    if (result is not null)
                    {
                        _kept = result;
                        _keptAt = Environment.TickCount64;
                    }
                }
            }
            owner.TrySetResult(result);
        }
    }

    [SupportedOSPlatform("windows")]
    private static PendingUpdateList? ReadWindows(DateTimeOffset now, bool online)
    {
        object? sessionObj = null;
        object? searcherObj = null;
        object? searchResultObj = null;
        object? updatesObj = null;

        try
        {
            var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session", throwOnError: true)!;
            sessionObj = Activator.CreateInstance(sessionType)!;
            dynamic session = sessionObj;
            TryRunCom(() => session.ClientApplicationID = "Remote PC Diagnostics");

            searcherObj = session.CreateUpdateSearcher();
            dynamic searcher = searcherObj;
            TryRunCom(() => searcher.Online = online);

            searchResultObj = searcher.Search(online ? OnlineDriverCriteria : "IsInstalled=0 and IsHidden=0");
            dynamic searchResult = searchResultObj;
            updatesObj = searchResult.Updates;
            dynamic updates = updatesObj;

            var pending = ReadPendingUpdatesCom(updates);
            var failed = online ? null : ReadFailedHistoryWindows(searcher, now);
            var (rebootRequired, rebootReasons) = ReadRebootStateWindows();

            return new(pending, rebootRequired, failed, rebootReasons.Count > 0 ? rebootReasons : null, CheckedOnline: online);
        }
        finally
        {
            SafeReleaseCom(updatesObj);
            SafeReleaseCom(searchResultObj);
            SafeReleaseCom(searcherObj);
            SafeReleaseCom(sessionObj);
        }
    }

    private static void TryRunCom(Action action)
    {
        try { action(); }
        catch (COMException) { }
    }

    [SupportedOSPlatform("windows")]
    private static List<PendingUpdate> ReadPendingUpdatesCom(dynamic updates)
    {
        var count = (int)updates.Count;
        var pending = new List<PendingUpdate>(count);
        for (var i = 0; i < count; i++)
        {
            if (ReadSingleUpdateCom(updates, i) is { } item)
                pending.Add(item);
        }
        return pending;
    }

    [SupportedOSPlatform("windows")]
    private static PendingUpdate? ReadSingleUpdateCom(dynamic updates, int index)
    {
        object? updateObj = null;
        object? identityObj = null;
        try
        {
            updateObj = updates.Item(index);
            dynamic u = updateObj;

            identityObj = u.Identity;
            dynamic? identity = identityObj;
            var rawId = identity is not null ? (string?)identity.UpdateID ?? "" : "";
            if (!Guid.TryParse(rawId, out var id)) return null;

            var title = TryReadCom(() => (string?)u.Title) ?? "";
            var driver = TryReadCom(() => Convert.ToInt32(u.Type, CultureInfo.InvariantCulture)) == 2;
            var sizeBytes = TryReadCom(() => Convert.ToInt64(u.MaxDownloadSize, CultureInfo.InvariantCulture));
            var downloaded = TryReadCom(() => (bool)u.IsDownloaded);
            var severity = TryReadCom(() => (string?)u.MsrcSeverity) ?? "";
            var driverModel = TryReadCom(() => (string?)u.DriverModel) ?? "";
            var mayNeedRestart = ReadMayNeedRestartCom(u);
            var kbs = ReadKbArticlesCom(u);
            var cats = ReadCategoriesCom(u);

            return new(id.ToString("D"), title, string.Join(", ", kbs), driver, string.Join(", ", cats),
                Math.Max(0, sizeBytes), downloaded, mayNeedRestart, severity, driverModel);
        }
        finally
        {
            SafeReleaseCom(identityObj);
            SafeReleaseCom(updateObj);
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool ReadMayNeedRestartCom(dynamic u)
    {
        object? behaviorObj = null;
        try
        {
            behaviorObj = u.InstallationBehavior;
            return behaviorObj is not null && Convert.ToInt32(((dynamic)behaviorObj).RebootBehavior, CultureInfo.InvariantCulture) != 0;
        }
        catch { return false; }
        finally { SafeReleaseCom(behaviorObj); }
    }

    [SupportedOSPlatform("windows")]
    private static List<string> ReadKbArticlesCom(dynamic u)
    {
        var kbs = new List<string>();
        object? kbObj = null;
        try
        {
            kbObj = u.KBArticleIDs;
            if (kbObj is null) return kbs;
            dynamic kbColl = kbObj;
            var kbCount = (int)kbColl.Count;
            for (var j = 0; j < kbCount; j++)
            {
                var kb = (string?)kbColl.Item(j);
                if (!string.IsNullOrWhiteSpace(kb)) kbs.Add("KB" + kb.Trim());
            }
        }
        catch { }
        finally { SafeReleaseCom(kbObj); }
        return kbs;
    }

    [SupportedOSPlatform("windows")]
    private static List<string> ReadCategoriesCom(dynamic u)
    {
        var cats = new List<string>();
        object? categoriesObj = null;
        try
        {
            categoriesObj = u.Categories;
            if (categoriesObj is null) return cats;
            dynamic catColl = categoriesObj;
            var catCount = Math.Min((int)catColl.Count, 2);
            for (var j = 0; j < catCount; j++)
            {
                object? catObj = null;
                try
                {
                    catObj = catColl.Item(j);
                    var name = (string?)((dynamic)catObj).Name;
                    if (!string.IsNullOrWhiteSpace(name)) cats.Add(name.Trim());
                }
                finally { SafeReleaseCom(catObj); }
            }
        }
        catch { }
        finally { SafeReleaseCom(categoriesObj); }
        return cats;
    }

    [SupportedOSPlatform("windows")]
    private static (bool RebootRequired, List<string> Reasons) ReadRebootStateWindows()
    {
        var rebootReasons = new List<string>();
        var rebootRequired = false;
        object? sysInfoObj = null;
        try
        {
            var sysInfoType = Type.GetTypeFromProgID("Microsoft.Update.SystemInfo", throwOnError: false);
            if (sysInfoType is not null)
            {
                sysInfoObj = Activator.CreateInstance(sysInfoType);
                if (sysInfoObj is not null && (bool)((dynamic)sysInfoObj).RebootRequired)
                {
                    rebootRequired = true;
                    rebootReasons.Add("Windows Update Agent");
                }
            }
        }
        catch { }
        finally { SafeReleaseCom(sysInfoObj); }

        foreach (var reason in ReadRegistryRebootReasons())
        {
            rebootRequired = true;
            if (!rebootReasons.Contains(reason, StringComparer.OrdinalIgnoreCase))
                rebootReasons.Add(reason);
        }
        return (rebootRequired, rebootReasons);
    }

    [SupportedOSPlatform("windows")]
    private static IReadOnlyList<FailedUpdate> ReadFailedHistoryWindows(dynamic searcher, DateTimeOffset now)
    {
        object? historyObj = null;
        try
        {
            var total = (int)searcher.GetTotalHistoryCount();
            if (total <= 0) return [];
            var take = Math.Min(total, MaxHistoryEntries);
            historyObj = searcher.QueryHistory(0, take);
            dynamic history = historyObj;
            var count = (int)history.Count;
            var entries = new List<UpdateHistoryEntry>(count);
            for (var i = 0; i < count; i++)
            {
                object? entryObj = null;
                object? identityObj = null;
                try
                {
                    entryObj = history.Item(i);
                    dynamic e = entryObj;
                    var title = TryReadCom(() => (string?)e.Title) ?? "";
                    if (string.IsNullOrWhiteSpace(title)) continue;

                    var operation = TryReadCom(() => Convert.ToInt32(e.Operation, CultureInfo.InvariantCulture));
                    var resultCode = TryReadCom(() => Convert.ToInt32(e.ResultCode, CultureInfo.InvariantCulture));
                    var hresult = TryReadCom(() => Convert.ToInt32(e.HResult, CultureInfo.InvariantCulture));
                    var date = TryReadComDate(() => (object?)e.Date);
                    if (date is null) continue;

                    var id = "";
                    try
                    {
                        identityObj = e.UpdateIdentity;
                        if (identityObj is not null)
                            id = (string?)((dynamic)identityObj).UpdateID ?? "";
                    }
                    catch { }

                    entries.Add(new(id.Trim(), title.Trim(), date.Value, operation, resultCode, hresult));
                }
                finally
                {
                    SafeReleaseCom(identityObj);
                    SafeReleaseCom(entryObj);
                }
            }
            var failed = SummarizeFailedHistory(entries, now);
            return failed.Count == 0 ? failed : AttachRunningProcesses(failed, ReadRunningProcesses());
        }
        catch
        {
            // History failure must never break pending-update detection.
            return [];
        }
        finally
        {
            SafeReleaseCom(historyObj);
        }
    }

    /// <summary>
    /// Filters raw WUA history entries down to updates whose <em>most recent</em> installation attempt failed within the last
    /// <see cref="FailedHistoryDays"/> days. Updates that later succeeded are excluded, as are single transient Defender
    /// Security Intelligence definition failures.
    /// </summary>
    public static IReadOnlyList<FailedUpdate> SummarizeFailedHistory(IEnumerable<UpdateHistoryEntry> history, DateTimeOffset? now = null)
    {
        var cutoff = (now ?? ReportClock.Now).AddDays(-FailedHistoryDays);
        var failed = new List<FailedUpdate>();

        var groups = history
            .Where(e => e.Operation == OperationInstallation && !string.IsNullOrWhiteSpace(e.Title))
            .GroupBy(e => !string.IsNullOrWhiteSpace(e.Id) ? e.Id : e.Title, StringComparer.OrdinalIgnoreCase);

        foreach (var group in groups)
        {
            if (TryBuildFailedUpdate(group, cutoff) is { } item)
                failed.Add(item);
        }

        return failed.OrderByDescending(f => f.LastFailed).ThenBy(f => f.Title, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    private static FailedUpdate? TryBuildFailedUpdate(IEnumerable<UpdateHistoryEntry> group, DateTimeOffset cutoff)
    {
        var ordered = group.OrderByDescending(e => e.Date).ToList();
        var latest = ordered[0];
        if (latest.ResultCode != ResultCodeFailed || latest.Date < cutoff)
            return null;

        // Count consecutive failed attempts since the most recent non-failed (e.g. succeeded) entry, within the window.
        var attempts = CountConsecutiveFailures(ordered, cutoff);
        if (attempts == 0) return null;
        // Defender signature updates run several times a day; ignore one-off transient failures.
        if (IsDefenderDefinition(latest.Title) && attempts < RepeatFailureCount)
            return null;

        return new(latest.Id, latest.Title, latest.Date, latest.HResult, attempts);
    }

    private static int CountConsecutiveFailures(List<UpdateHistoryEntry> ordered, DateTimeOffset cutoff)
    {
        var attempts = 0;
        foreach (var entry in ordered)
        {
            if (entry.ResultCode != ResultCodeFailed) break;
            if (entry.Date >= cutoff) attempts++;
        }
        return attempts;
    }

    private static bool IsDefenderDefinition(string title) =>
        title.Contains("KB2267602", StringComparison.OrdinalIgnoreCase)
        || title.Contains("Security Intelligence Update for Microsoft Defender", StringComparison.OrdinalIgnoreCase);

    /// <summary>Formats a Windows Update <c>HRESULT</c> as hex with a plain-English hint for common failure codes.</summary>
    public static string DescribeHResult(int hresult)
    {
        if (hresult == 0) return "Unknown error";
        var code = $"0x{unchecked((uint)hresult):X8}";
        var hint = unchecked((uint)hresult) switch
        {
            0x80070643 => "Installer error (often WinRE partition or .NET)",
            0x800F081F or 0x800F0988 or 0x800F0922 or 0x800F0900 or 0x80073701 => "Servicing or component store error (try DISM / SFC)",
            0x80070070 => "Not enough free disk space",
            0x80070005 => "Access denied",
            0x8024001E or 0x80240030 => "Restart required or update service interrupted",
            0x80072EE2 or 0x80072EFD or 0x8024402C or 0x80244022 => "Network or Windows Update server unreachable",
            0x80073D02 => "App or framework is currently running — close it or restart before retrying",
            0x80070020 => "File in use by a running app — close it or restart before retrying",
            0x80070652 => "Another installation is already in progress",
            0x8024200B or 0x80240022 => "Update package failed to install",
            _ => null
        };
        return hint is null ? code : $"{code} ({hint})";
    }

    private static T? TryReadCom<T>(Func<T> read)
    {
        try { return read(); }
        catch { return default; }
    }

    private static DateTimeOffset? TryReadComDate(Func<object?> read)
    {
        try
        {
            var raw = read();
            if (raw is DateTime dt && dt != default)
                return new DateTimeOffset(dt.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(dt, DateTimeKind.Utc) : dt);
            if (raw is DateTimeOffset dto && dto != default)
                return dto;
            return null;
        }
        catch { return null; }
    }

    [SupportedOSPlatform("windows")]
    private static void SafeReleaseCom(object? obj)
    {
        if (obj is null) return;
        try
        {
            if (Marshal.IsComObject(obj))
                Marshal.FinalReleaseComObject(obj);
        }
        catch { }
    }

    /// <summary>Parses the JSON shape previously emitted by PendingUpdates.ps1; kept for tests and offline fixtures.</summary>
    public static PendingUpdateList? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !Bool(root, "Ok")) return null;
            var updates = ParseJsonUpdates(root);
            return new(updates, Bool(root, "RebootRequired"));
        }
        catch (JsonException) { return null; }
    }

    private static List<PendingUpdate> ParseJsonUpdates(JsonElement root)
    {
        var updates = new List<PendingUpdate>();
        if (!root.TryGetProperty("Updates", out var list)) return updates;

        // Windows PowerShell writes a one-item list as the item itself.
        var items = list.ValueKind == JsonValueKind.Array ? list.EnumerateArray().ToList()
            : list.ValueKind == JsonValueKind.Object ? [list] : [];
        foreach (var u in items)
        {
            if (TryParseJsonUpdate(u) is { } parsed)
                updates.Add(parsed);
        }
        return updates;
    }

    private static PendingUpdate? TryParseJsonUpdate(JsonElement u)
    {
        if (u.ValueKind != JsonValueKind.Object || !Guid.TryParse(Str(u, "Id"), out var id))
            return null;
        return new(id.ToString("D"), Str(u, "Title"), Str(u, "Kb"), Bool(u, "Driver"), Str(u, "Category"),
            ParseSizeBytes(Str(u, "SizeBytes")),
            Bool(u, "Downloaded"), Bool(u, "MayNeedRestart"), Str(u, "Severity"), Str(u, "DriverModel"));
    }

    private static long ParseSizeBytes(string raw)
    {
        if (long.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var size))
            return Math.Max(0, size);
        return decimal.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var big)
            ? (long)Math.Clamp(big, 0m, long.MaxValue)
            : 0;
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) ? v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.ValueKind == JsonValueKind.Number ? v.GetRawText() : "" : "";

    private static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    public const string CbsRebootPendingKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
    public const string WuRebootRequiredKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
    public const string SessionManagerKey = @"SYSTEM\CurrentControlSet\Control\Session Manager";
    public const string PendingFileRenameValue = "PendingFileRenameOperations";
    /// <summary>The session manager's second pending-rename list. Same meaning as <see cref="PendingFileRenameValue"/>.</summary>
    public const string PendingFileRenameValue2 = "PendingFileRenameOperations2";
    public const string PendingFileRenameReason = "Pending file rename operations";

    /// <summary>Reads standard HKLM pending-restart markers: CBS RebootPending, WU RebootRequired, and PendingFileRenameOperations.</summary>
    public static IReadOnlyList<string> ReadRegistryRebootReasons(
        Func<string, bool>? hklmKeyExists = null,
        Func<string, string, bool>? hklmNonEmptyMultiString = null)
    {
        var keyExists = hklmKeyExists ?? (path =>
        {
            if (!OperatingSystem.IsWindows()) return false;
            try { using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(path, writable: false); return k is not null; }
            catch { return false; }
        });
        var hasMulti = hklmNonEmptyMultiString ?? ((path, name) =>
        {
            if (!OperatingSystem.IsWindows()) return false;
            try
            {
                using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(path, writable: false);
                return k?.GetValue(name) is string[] arr && arr.Any(s => !string.IsNullOrWhiteSpace(s));
            }
            catch { return false; }
        });

        var reasons = new List<string>();
        if (keyExists(CbsRebootPendingKey)) reasons.Add("Component-Based Servicing (CBS)");
        if (keyExists(WuRebootRequiredKey)) reasons.Add("Windows Update");
        if (hasMulti(SessionManagerKey, PendingFileRenameValue)) reasons.Add(PendingFileRenameReason);
        return reasons;
    }

    /// <summary>
    /// The card listing the pending Windows updates (<paramref name="drivers"/> false) or driver updates (true), one Install button per
    /// update. A list that couldn't be read gives a neutral card that says so: it doesn't change the check's result.
    /// </summary>
    public static AreaCard Card(
        PendingUpdateList? list,
        bool drivers,
        Drivers.VendorDriverScan? vendor = null,
        Drivers.VendorDriverInstallLog? vendorInstalls = null,
        bool searching = false)
    {
        var id = drivers ? DriverCardId : SoftwareCardId;
        var title = drivers ? "Pending driver updates" : "Pending Windows updates";
        var word = drivers ? "driver update" : "update";
        string[] columns = drivers ? ["Driver update", "Device", "Size", "Restart"] : ["Update", "Category", "Size", "Restart"];
        if (drivers && vendor is not null) return DriverCard(list, vendor, columns, vendorInstalls, searching);
        if (list is null && searching)
            return new(id, title, AreaLevel.Neutral, StillSearching, "", columns, [], EmptyText: StillSearchingNote);
        if (list is null)
            return new(id, title, AreaLevel.Neutral, "Not available", "", columns, [],
                EmptyText: "Windows couldn't be asked which updates are waiting. Use \"Check & install\" to check with Windows Update.");

        var mine = list.Updates.Where(u => u.Driver == drivers)
            .OrderByDescending(u => u.Severity.Length > 0)
            .ThenBy(u => u.Title, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        var rows = mine.Take(MaxRows).Select(u => BuildUpdateRow(u, drivers)).ToList();
        var actions = BuildCardActions(mine.Count, drivers, list.RebootRequired);
        var headline = BuildCardHeadline(mine.Count, drivers, word, list.RebootRequired);
        var meta = BuildCardMeta(mine.Count, list);

        return new(id, title, mine.Count == 0 && !list.RebootRequired ? AreaLevel.Ok : AreaLevel.Neutral, headline, meta, columns, rows,
            EmptyText: mine.Count == 0 ? "Windows lists nothing waiting. \"Check & install\" asks Windows Update for anything newer." : null,
            Note: list.CheckedOnline ? $"Windows Update was checked online {list.CheckedAgo()}."
                : "From Windows' last check with Windows Update. \"Check & install\" checks again online.",
            Actions: actions.Count > 0 ? actions : null);
    }

    /// <summary>
    /// The driver updates waiting for this PC: Windows Update's, the PC maker's newer packages, and the maker's packages that an earlier
    /// install showed can't change anything more (not counted as waiting).
    /// </summary>
    internal static (List<PendingUpdate> WindowsUpdate, List<Drivers.VendorDriverUpdate> Maker, List<(Drivers.VendorDriverUpdate Update, Drivers.VendorDriverInstallOutcome Outcome)> Settled)
        WaitingDrivers(PendingUpdateList? list, Drivers.VendorDriverScan? vendor, Drivers.VendorDriverInstallLog? vendorInstalls)
    {
        var wu = list?.Updates.Where(u => u.Driver).OrderByDescending(u => u.Severity.Length > 0)
            .ThenBy(u => u.Title, StringComparer.CurrentCultureIgnoreCase).ToList() ?? [];
        var waiting = new List<Drivers.VendorDriverUpdate>();
        var settled = new List<(Drivers.VendorDriverUpdate Update, Drivers.VendorDriverInstallOutcome Outcome)>();
        if (vendor is null) return (wu, waiting, settled);
        foreach (var u in vendor.Updates.Where(u => u.HardwarePresent != false).OrderBy(u => u.Title, StringComparer.CurrentCultureIgnoreCase))
        {
            if (vendorInstalls is not null && !string.IsNullOrWhiteSpace(u.PackageId)
                && vendorInstalls.TryGet(vendor.Vendor, u.PackageId, out var outcome)
                && IsSettledVendorOutcome(u, outcome))
                settled.Add((u, outcome));
            else
                waiting.Add(u);
        }
        return (wu, waiting, settled);
    }

    /// <summary>
    /// The driver-updates card with the PC maker's newer packages after Windows Update's: one card for every out-of-date driver.
    /// Non-firmware maker rows get an "Install from {Vendor}" action alongside the download link, and the card gets an
    /// "Install all from {Vendor}" action (kept separate from Windows Update's "Check &amp; install driver updates").
    /// </summary>
    private static AreaCard DriverCard(
        PendingUpdateList? list,
        Drivers.VendorDriverScan vendor,
        string[] columns,
        Drivers.VendorDriverInstallLog? vendorInstalls,
        bool searching)
    {
        var (wu, actionableMaker, settledMaker) = WaitingDrivers(list, vendor, vendorInstalls);
        var normVendor = Drivers.VendorDriverInstaller.NormalizeVendor(vendor.Vendor);

        var rows = wu.Select(u => BuildUpdateRow(u, drivers: true))
            .Concat(actionableMaker.Select(u => VendorRow(vendor.Vendor, normVendor, u, OverlapsWindowsUpdate(u, wu), vendorInstalls, settledOutcome: null)))
            .Concat(settledMaker.Select(s => VendorRow(vendor.Vendor, normVendor, s.Update, OverlapsWindowsUpdate(s.Update, wu), vendorInstalls, settledOutcome: s.Outcome)))
            .Take(MaxRows)
            .ToList();
        var total = wu.Count + actionableMaker.Count;

        var installableMaker = normVendor is null
            ? []
            : actionableMaker.Where(u => u.HardwarePresent != false
                && !Drivers.VendorDriverInstaller.IsFirmwareOrBiosPackage(u)
                && Drivers.VendorDriverInstaller.FormatTarget(normVendor, u.PackageId, u.DownloadUrl) is not null)
                .ToList();
        var vendorRestartNeeded = vendorInstalls?.AnyRestartNeeded == true;
        var anyRebootRequired = list?.RebootRequired == true || vendorRestartNeeded;

        var headline = total == 0 && list is null && searching ? StillSearching : total == 0 ? "No driver updates waiting" : AreaModuleBase.Plural(total, "driver update") + " waiting";
        var parts = new List<string>();
        if (list is null) parts.Add(searching ? StillSearching : "Windows Update couldn't be asked");
        else if (list.RebootRequired) parts.Add(BuildCardMeta(wu.Count, list));
        else if (wu.Count > 0) parts.Add($"{wu.Count} from Windows Update");
        if (actionableMaker.Count > 0) parts.Add($"{actionableMaker.Count} newer from {vendor.Vendor}");
        if (settledMaker.Count > 0) parts.Add($"{settledMaker.Count} checked with {vendor.Vendor} (no action needed)");
        if (vendorRestartNeeded && list?.RebootRequired != true) parts.Add("Restart Windows to finish applying installed drivers");
        if (vendor.Problem is not null)
        {
            // Only Windows Update answered: don't say the maker was checked too.
            if (parts.Count == 0) parts.Add(list!.CheckedOnline ? $"Checked online with Windows Update {list.CheckedAgo()}" : "Checked with Windows Update");
            parts.Add($"{vendor.Vendor} couldn't be checked");
        }
        if (parts.Count == 0) parts.Add(list!.CheckedOnline ? $"Checked online with Windows Update and {vendor.Vendor} {list.CheckedAgo()}" : $"Checked with Windows Update and {vendor.Vendor}");

        var notes = new List<string>
        {
            list is null && searching ? StillSearchingNote
                : list is null ? "Windows Update couldn't be asked: \"Check & install\" checks again online."
                : list.CheckedOnline ? $"Windows Update was checked online {list.CheckedAgo()}."
                : "Windows Update: from Windows' last check. \"Check & install\" checks again online.",
        };
        notes.Add(vendor.Problem is { } problem
            ? $"{vendor.Vendor}: {problem}"
            : installableMaker.Count > 0
                ? $"{vendor.Vendor}: from {vendor.Vendor}'s driver catalog for this model ({AreaModuleBase.Plural(vendor.Compared, "package")} matched this PC). Install directly from {vendor.Vendor} or download from {vendor.Vendor}'s site. When Windows Update also offers that driver, install Windows Update's first and check again."
                : $"{vendor.Vendor}: from {vendor.Vendor}'s driver catalog for this model ({AreaModuleBase.Plural(vendor.Compared, "package")} matched this PC). Download and run them from {vendor.Vendor}. When Windows Update also offers that driver, install Windows Update's first and check again.");

        var actions = new List<AreaAction>();
        if (wu.Count > 0) actions.Add(new(RemediationKind.CheckAndInstallDriverUpdates, wu.Count > 1 ? "Check & install all driver updates" : "Check & install driver updates"));
        if (normVendor is not null && installableMaker.Count > 0
            && Drivers.VendorDriverInstaller.FormatBatchTarget(normVendor, installableMaker.Select(u => u.PackageId)) is { } batchTarget)
        {
            Drivers.VendorDriverInstaller.TryParseBatchTarget(batchTarget, out _, out var includedIds);
            var includedSet = new HashSet<string>(includedIds, StringComparer.OrdinalIgnoreCase);
            var includedPackages = installableMaker.Where(u => includedSet.Contains(u.PackageId)).ToList();
            var batchLabel = string.Join(", ", includedPackages.Select(u => $"{u.Title} ({u.PackageId})"));
            actions.Add(new(RemediationKind.InstallAllVendorDrivers, $"Install all from {normVendor}", batchTarget, batchLabel));
        }
        if (anyRebootRequired) actions.Add(RestartAction);

        return new(DriverCardId, "Pending driver updates", total == 0 && list is { RebootRequired: false } && !vendorRestartNeeded ? AreaLevel.Ok : AreaLevel.Neutral,
            headline, string.Join(" · ", parts), columns, rows,
            EmptyText: total > 0 || rows.Count > 0 ? null
                : vendor.Problem is null ? $"Neither Windows Update nor {vendor.Vendor} lists a newer driver. \"Check & install\" asks Windows Update again."
                : list is null ? $"No answer about newer drivers from Windows Update or {vendor.Vendor}. \"Check & install\" asks Windows Update again."
                : $"Windows Update lists no newer driver, but {vendor.Vendor} couldn't be checked. \"Check & install\" asks Windows Update again.",
            Note: string.Join(" ", notes),
            Actions: actions.Count > 0 ? actions : null,
            PreserveRowOrder: false);
    }

    /// <summary>
    /// True when a prior verified install of this exact package already proved it cannot change anything further
    /// (<c>already_current</c>, <c>staged_no_device</c>, <c>partial</c>, or <c>updated</c>) and the catalog does not offer
    /// a newer INF/package version than what was tried.
    /// </summary>
    internal static bool IsSettledVendorOutcome(Drivers.VendorDriverUpdate u, Drivers.VendorDriverInstallOutcome outcome)
    {
        if (outcome.Outcome is not (Drivers.VendorDriverOutcomes.AlreadyCurrent
            or Drivers.VendorDriverOutcomes.StagedNoDevice
            or Drivers.VendorDriverOutcomes.Partial))
        {
            return false;
        }

        // If the vendor later updates the package's INF/version to something strictly newer than what was tried, re-offer it.
        var triedTarget = Drivers.DriverVersion.Parse(outcome.TargetVersion);
        var currentAvail = Drivers.DriverVersion.Parse(u.AvailableVersion);
        var currentPkg = Drivers.DriverVersion.Parse(u.PackageVersion);
        if (triedTarget is not null)
        {
            var normTried = Drivers.DriverVersion.Normalize(triedTarget);
            if (currentAvail is not null && Drivers.DriverVersion.Normalize(currentAvail) > normTried)
                return false;
            if (currentPkg is not null && Drivers.DriverVersion.Normalize(currentPkg) > normTried)
                return false;
        }

        // If the bound driver was rolled back to something older than when we ran the package, re-offer it.
        var triedBefore = Drivers.DriverVersion.Parse(outcome.InstalledVersionBefore);
        var currentInstalled = Drivers.DriverVersion.Parse(u.BoundDriverVersion ?? u.InstalledVersion);
        if (triedBefore is not null && currentInstalled is not null
            && Drivers.DriverVersion.Normalize(currentInstalled) < Drivers.DriverVersion.Normalize(triedBefore))
        {
            return false;
        }

        return true;
    }

    private static AreaRow VendorRow(
        string vendor,
        string? normVendor,
        Drivers.VendorDriverUpdate u,
        bool overlapsWu,
        Drivers.VendorDriverInstallLog? vendorInstalls,
        Drivers.VendorDriverInstallOutcome? settledOutcome = null)
    {
        var size = u.SizeBytes > 0 ? Osquery.HardwareInventory.FormatBytes(u.SizeBytes) : "";
        var installTarget = settledOutcome is null && normVendor is not null && u.HardwarePresent != false && !Drivers.VendorDriverInstaller.IsFirmwareOrBiosPackage(u)
            ? Drivers.VendorDriverInstaller.FormatTarget(normVendor, u.PackageId, u.DownloadUrl)
            : null;
        IReadOnlyList<AreaAction>? rowActions = installTarget is not null
            ? [new AreaAction(RemediationKind.ReinstallVendorDriver, $"Install from {normVendor}", installTarget, $"{u.Title} ({u.PackageId})")]
            : null;

        string restartText;
        Drivers.VendorDriverInstallOutcome? knownOutcome = settledOutcome;
        if (knownOutcome is null && vendorInstalls is not null && !string.IsNullOrWhiteSpace(u.PackageId)
            && vendorInstalls.TryGet(vendor, u.PackageId, out var logged))
        {
            knownOutcome = logged;
        }
        if (knownOutcome is not null)
        {
            restartText = knownOutcome.RebootRequired
                ? (knownOutcome.RebootComponents is { Count: > 0 } comps
                    ? $"Restart required ({string.Join(", ", comps)})"
                    : "Restart required")
                : "No";
        }
        else
        {
            restartText = "May be needed";
        }

        var hasBoundLabel = !string.IsNullOrWhiteSpace(u.BoundDriverInf) || !string.IsNullOrWhiteSpace(u.BoundDriverVersion);
        var boundDriverPart = hasBoundLabel
            ? string.Join(" ", new[] { u.BoundDriverInf, string.IsNullOrWhiteSpace(u.BoundDriverVersion) ? u.InstalledVersion : u.BoundDriverVersion }.Where(s => !string.IsNullOrWhiteSpace(s)))
            : null;
        var pkgVerPart = !string.IsNullOrWhiteSpace(u.PackageVersion) ? u.PackageVersion : u.AvailableVersion;

        string deviceColumn;
        if (settledOutcome is not null)
        {
            deviceColumn = settledOutcome.Outcome switch
            {
                Drivers.VendorDriverOutcomes.AlreadyCurrent => boundDriverPart is not null
                    ? $"Already current: the device uses {boundDriverPart}"
                    : "Already current",
                Drivers.VendorDriverOutcomes.StagedNoDevice => "No matching device on this PC (staged to driver store)",
                Drivers.VendorDriverOutcomes.Partial => boundDriverPart is not null
                    ? $"Partly applied · Device driver: {boundDriverPart} · {vendor} package: {pkgVerPart}"
                    : $"Partly applied ({vendor} package: {pkgVerPart})",
                Drivers.VendorDriverOutcomes.Updated => boundDriverPart is not null
                    ? $"Applied · Device driver: {boundDriverPart}"
                    : $"Applied ({vendor} package: {pkgVerPart})",
                _ => boundDriverPart is not null
                    ? $"Device driver: {boundDriverPart} · {vendor} package: {pkgVerPart}"
                    : $"Newer from {vendor} (installed {u.InstalledVersion})",
            };
        }
        else
        {
            deviceColumn = boundDriverPart is not null
                ? $"Device driver: {boundDriverPart} · {vendor} package: {pkgVerPart}"
                : $"Newer from {vendor} (installed {u.InstalledVersion})";
            if (overlapsWu)
                deviceColumn += " · Also on Windows Update (install WU first)";
        }

        var versionDetailLine = boundDriverPart is not null
            ? $"Device driver: {boundDriverPart} · {vendor} package: {pkgVerPart}" + (!string.Equals(pkgVerPart, u.AvailableVersion, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(u.AvailableVersion) ? $" (INF {u.AvailableVersion})" : "")
            : $"Installed: {u.InstalledVersion} · {vendor}: {u.AvailableVersion}";

        var detail = string.Join("\n", new[]
        {
            $"{u.Title} ({u.Category})",
            versionDetailLine,
            settledOutcome is not null ? $"Last install outcome: {settledOutcome.Outcome}" : null,
            settledOutcome is null && overlapsWu ? "Windows Update also offers a driver for this device — install Windows Update's first and check again." : null,
            u.Released is { } d ? $"Released: {d.ToString("d", CultureInfo.CurrentCulture)}" : null,
            u.PackageId.Length > 0 ? $"Package: {u.PackageId}" : null,
            $"Download: {u.DownloadUrl}",
            u.DetailsUrl is { } notes ? $"Release notes: {notes}" : null,
        }.Where(l => l is not null));
        return new(AreaLevel.Neutral,
            [$"{u.Title} {u.AvailableVersion}", deviceColumn, size, restartText],
            [null, null, u.SizeBytes.ToString("D20", CultureInfo.InvariantCulture), null],
            Key: $"{vendor.ToLowerInvariant()}:{u.PackageId}",
            Detail: detail,
            LinkUri: settledOutcome is null ? u.DownloadUrl : null,
            LinkText: settledOutcome is null ? $"Download from {vendor}" : null,
            Actions: rowActions);
    }

    private static readonly HashSet<string> DriverOverlapStopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "driver", "drivers", "software", "update", "updates", "system", "device", "devices", "controller",
        "adapter", "corporation", "corp", "inc", "ltd", "microsoft", "windows", "generic", "standard",
        "series", "family", "package", "installer", "extension", "component", "utility", "version",
        "for", "and", "the", "with", "high", "definition", "universal", "micro", "hp", "dell", "lenovo",
        "enabling", "application", "support", "hardware", "interface", "bus", "host", "root", "hub",
    };

    /// <summary>
    /// True when a Windows Update driver row appears to cover the same hardware driver as <paramref name="maker"/>
    /// (at least two shared concrete tokens such as <c>intel</c> + <c>bluetooth</c>, or a shared alphanumeric model ID).
    /// </summary>
    internal static bool OverlapsWindowsUpdate(Drivers.VendorDriverUpdate maker, IReadOnlyList<PendingUpdate> wuDrivers)
    {
        if (wuDrivers.Count == 0 || string.IsNullOrWhiteSpace(maker.Title)) return false;
        var makerTokens = TokenizeDriverOverlap(maker.Title);
        if (makerTokens.Count == 0) return false;
        foreach (var wu in wuDrivers)
        {
            var wuTokens = TokenizeDriverOverlap($"{wu.Title} {wu.DriverModel}");
            if (wuTokens.Count == 0) continue;
            var shared = 0;
            foreach (var tok in makerTokens)
            {
                if (!wuTokens.Contains(tok)) continue;
                if (IsSpecificModelToken(tok)) return true;
                shared++;
                if (shared >= 2) return true;
            }
        }
        return false;
    }

    private static HashSet<string> TokenizeDriverOverlap(string? text)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(text)) return result;
        var normalized = text.Replace("Wi-Fi", "wifi", StringComparison.OrdinalIgnoreCase);
        foreach (var raw in normalized.Split([' ', '\t', '-', '_', '/', '\\', '(', ')', ',', '.', ':', ';', '[', ']'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (raw.Length < 3 || raw.All(char.IsAsciiDigit)) continue;
            var tok = raw.ToLowerInvariant() switch
            {
                "wlan" or "wireless" => "wifi",
                "gbe" or "gigabit" or "lan" => "ethernet",
                "graphics" or "video" => "display",
                "sound" => "audio",
                var other => other,
            };
            if (!DriverOverlapStopWords.Contains(tok))
                result.Add(tok);
        }
        return result;
    }

    private static bool IsSpecificModelToken(string tok) =>
        tok.Length >= 4 && tok.Any(char.IsAsciiLetter) && tok.Any(char.IsAsciiDigit);

    private static AreaRow BuildUpdateRow(PendingUpdate u, bool drivers)
    {
        var category = drivers ? u.DriverModel : string.Join(" · ", new[] { u.Kb, u.Severity, u.Category }.Where(x => x.Length > 0));
        var size = u.SizeBytes > 0 ? Osquery.HardwareInventory.FormatBytes(u.SizeBytes) : "";
        return new(AreaLevel.Neutral,
            [u.Title, category, size, u.MayNeedRestart ? "May be needed" : "No"],
            [null, null, u.SizeBytes.ToString("D20", System.Globalization.CultureInfo.InvariantCulture), null], Key: u.Id,
            Actions: [new AreaAction(RemediationKind.InstallUpdate, "Install", u.Id, u.Title)]);
    }

    private static List<AreaAction> BuildCardActions(int count, bool drivers, bool rebootRequired)
    {
        var actions = new List<AreaAction>();
        if (drivers && count > 0)
            actions.Add(new(RemediationKind.CheckAndInstallDriverUpdates,
                count > 1 ? "Check & install all driver updates" : "Check & install driver updates"));
        else if (!drivers && count > 1)
            actions.Add(new(RemediationKind.CheckAndInstallWindowsUpdates, "Check & install all updates"));
        if (rebootRequired) actions.Add(RestartAction);
        return actions;
    }

    private static string BuildCardHeadline(int count, bool drivers, string word, bool rebootRequired = false)
    {
        if (count == 0)
        {
            if (rebootRequired) return "Restart required";
            return drivers ? "No driver updates waiting" : "No updates waiting";
        }
        return AreaModuleBase.Plural(count, word) + " waiting";
    }

    private static string BuildCardMeta(int count, PendingUpdateList list)
    {
        if (list.RebootRequired)
        {
            var onlyPendingRename = list.RebootReasons is { Count: 1 }
                && string.Equals(list.RebootReasons[0], PendingFileRenameReason, StringComparison.OrdinalIgnoreCase);
            if (onlyPendingRename)
            {
                return count == 0
                    ? "No new updates to download · restart to finish pending file operations"
                    : "Windows has pending file operations waiting for a restart";
            }
            var rebootSuffix = list.RebootReasons is { Count: > 0 } ? $" ({string.Join(", ", list.RebootReasons)})" : "";
            return $"Windows is waiting for a restart to finish installing updates{rebootSuffix}";
        }
        if (count > 0) return "Install one at a time, or all at once";
        return list.CheckedOnline ? $"Checked online with Windows Update {list.CheckedAgo()}" : "As of Windows' last check with Windows Update";
    }

    private const string StillSearching = "Windows Update is still searching";
    private const string StillSearchingNote = StillSearching + ". Run this check again in a minute to see what it found.";

    public const string CloseAndUpdatePrefix = "close:";

    /// <summary>Encodes process names to stop before retrying Windows Update into a <see cref="RemediationKind.CheckAndInstallWindowsUpdates"/> target.</summary>
    public static string CloseAndUpdateTarget(IEnumerable<string> processNames) =>
        CloseAndUpdatePrefix + string.Join(",", processNames.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()).Distinct(StringComparer.OrdinalIgnoreCase));

    /// <summary>Parses a <c>close:proc1,proc2</c> target into distinct, non-protected process names.</summary>
    public static bool TryParseCloseAndUpdateTarget(string? target, out IReadOnlyList<string> processes)
    {
        if (target is null || !target.StartsWith(CloseAndUpdatePrefix, StringComparison.OrdinalIgnoreCase))
        {
            processes = [];
            return false;
        }
        var list = target[CloseAndUpdatePrefix.Length..]
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(p => p.Length > 0 && !ProcessProtection.IsProtected(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        processes = list;
        return list.Count > 0;
    }

    private static readonly HashSet<string> GenericUpdateTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft", "windows", "update", "cumulative", "security", "intelligence", "defender", "driver",
        "runtime", "framework", "component", "system", "service", "services", "desktop", "app", "apps",
        "client", "platform", "core", "sdk", "pack", "feature", "quality", "preview", "net", "dotnet",
        "x64", "x86", "arm64", "win32", "win64", "store", "package", "installer", "version", "for"
    };

    /// <summary>
    /// Matches failed update titles (such as Store/AppX packages or named apps) against currently running non-protected
    /// processes so the user can see which running apps may be blocking the update and close them before retrying.
    /// </summary>
    public static IReadOnlyList<FailedUpdate> AttachRunningProcesses(
        IReadOnlyList<FailedUpdate> failed,
        IReadOnlyList<(string ProcessName, string? ExecutablePath)> runningProcesses)
    {
        if (failed.Count == 0 || runningProcesses.Count == 0) return failed;
        var candidates = runningProcesses
            .Where(p => !string.IsNullOrWhiteSpace(p.ProcessName) && !ProcessProtection.IsProtected(p.ProcessName))
            .ToList();
        if (candidates.Count == 0) return failed;

        var result = new List<FailedUpdate>(failed.Count);
        foreach (var item in failed)
        {
            var matched = MatchRunningProcesses(item.Title, candidates);
            result.Add(matched.Count > 0 ? item with { RunningProcesses = matched } : item);
        }
        return result;
    }

    private static IReadOnlyList<string> MatchRunningProcesses(
        string title,
        List<(string ProcessName, string? ExecutablePath)> candidates)
    {
        if (string.IsNullOrWhiteSpace(title)) return [];

        // Strip leading Microsoft Store product IDs like "9WZDNCRFJ3TJ-" or "9NKRJ3SJ9SDG-".
        var clean = title.Trim();
        var dash = clean.IndexOf('-');
        if (dash is >= 10 and <= 14 && clean[..dash].All(char.IsLetterOrDigit))
            clean = clean[(dash + 1)..].Trim();

        // Extract dotted package name if present (e.g., "Microsoft.WindowsTerminal" or "Microsoft.WindowsAppRuntime.1.8").
        string? packageStem = null;
        var firstSpace = clean.IndexOf(' ');
        var firstChunk = firstSpace > 0 ? clean[..firstSpace] : clean;
        if (firstChunk.Contains('.') && firstChunk.Length >= 8)
            packageStem = firstChunk;

        // Specific non-generic app tokens (e.g., "WindowsTerminal", "ScreenSketch", "Teams", "Acrobat").
        var tokens = clean
            .Split(['.', ' ', '-', '_', '(', ')', '/', '\\', ':'], StringSplitOptions.RemoveEmptyEntries)
            .Where(t => t.Length >= 4
                && !t.All(c => char.IsDigit(c) || c == '.')
                && !(t.StartsWith("KB", StringComparison.OrdinalIgnoreCase) && t.Length >= 6 && t[2..].All(char.IsDigit))
                && !GenericUpdateTokens.Contains(t))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var matches = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (procName, exePath) in candidates)
        {
            var baseName = Path.GetFileNameWithoutExtension(procName.Trim());
            if (baseName.Length < 4 || ProcessProtection.IsProtected(baseName)) continue;

            if (packageStem is not null && !string.IsNullOrWhiteSpace(exePath)
                && exePath.Contains(packageStem, StringComparison.OrdinalIgnoreCase))
            {
                matches.Add(baseName);
                continue;
            }

            if (tokens.Any(t => string.Equals(baseName, t, StringComparison.OrdinalIgnoreCase)))
                matches.Add(baseName);
        }

        return matches.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static IReadOnlyList<(string ProcessName, string? ExecutablePath)> ReadRunningProcesses()
    {
        var list = new List<(string, string?)>();
        try
        {
            foreach (var p in System.Diagnostics.Process.GetProcesses())
            {
                try
                {
                    var name = p.ProcessName;
                    string? path = null;
                    try { path = p.MainModule?.FileName; } catch { }
                    if (!string.IsNullOrWhiteSpace(name)) list.Add((name, path));
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
        }
        catch { }
        return list;
    }

    /// <summary>
    /// The card listing Windows updates whose most recent installation attempt failed in the last <see cref="FailedHistoryDays"/> days.
    /// Returns null when there are no failed updates to report.
    /// </summary>
    public static AreaCard? FailedCard(PendingUpdateList? list)
    {
        var failed = list?.FailedUpdates;
        if (failed is null || failed.Count == 0) return null;

        string[] columns = ["Update", "Last failed", "Attempts", "Error"];
        var rows = failed.Take(MaxRows).Select(f =>
        {
            var err = DescribeHResult(f.HResult);
            var running = f.RunningProcesses is { Count: > 0 } procs
                ? $"Currently running: {string.Join(", ", procs)}"
                : null;
            var detail = string.Join("\n", new[]
            {
                f.Title,
                $"Last failed: {WindowsEventLog.FormatTime(f.LastFailed)}",
                $"Failed attempts (last {FailedHistoryDays} days): {f.FailedAttempts}",
                $"Error: {err}",
                running,
                string.IsNullOrWhiteSpace(f.Id) ? null : $"Update ID: {f.Id}"
            }.Where(line => line is not null));
            return new AreaRow(
                f.FailedAttempts >= RepeatFailureCount ? AreaLevel.Error : AreaLevel.Warning,
                [f.Title, WindowsEventLog.FormatTime(f.LastFailed), f.FailedAttempts.ToString(CultureInfo.InvariantCulture), err],
                [null, AreaSort.TimeKey(f.LastFailed), f.FailedAttempts.ToString("D6", CultureInfo.InvariantCulture), null],
                Detail: detail,
                Key: string.IsNullOrWhiteSpace(f.Id) ? null : f.Id);
        }).ToList();

        var latest = failed[0];
        var blocking = failed
            .SelectMany(f => f.RunningProcesses ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p) && !ProcessProtection.IsProtected(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var actions = new List<AreaAction>();
        if (blocking.Count > 0)
        {
            actions.Add(new(
                RemediationKind.CheckAndInstallWindowsUpdates,
                "Close running apps & retry updates",
                CloseAndUpdateTarget(blocking),
                string.Join(", ", blocking)));
        }
        actions.Add(new(RemediationKind.CheckAndInstallWindowsUpdates, "Check & install updates"));
        if (list!.RebootRequired) actions.Add(RestartAction);

        var note = blocking.Count > 0
            ? $"From Windows Update history over the last {FailedHistoryDays} days. Currently running: {string.Join(", ", blocking)} — closing them before retrying can let the update finish."
            : $"From Windows Update history over the last {FailedHistoryDays} days. Updates that later succeeded are not shown.";

        return new(
            FailedCardId,
            "Failed Windows updates",
            AreaLevel.Warning,
            AreaModuleBase.Plural(failed.Count, "failed update"),
            $"Latest: {latest.Title}, {WindowsEventLog.FormatTime(latest.LastFailed)}",
            columns,
            rows,
            Note: note,
            Actions: actions);
    }

    /// <summary>The restart step offered next to fixes that can leave Windows waiting for a restart.</summary>
    public static AreaAction RestartAction => new(RemediationKind.ScheduleCleanRestart, "Restart Windows in 60s", "", "Restart to finish");
}
