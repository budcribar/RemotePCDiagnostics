using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Core.Alerts;

/// <summary>
/// Whether Windows is waiting to restart, from the same registry markers <see cref="PendingUpdates.ReadRegistryRebootReasons"/> uses
/// (Component Based Servicing, Windows Update, and <c>PendingFileRenameOperations</c>) plus <c>PendingFileRenameOperations2</c>,
/// a Configuration Manager / Client SDK reboot flag, and a computer name that has not taken effect yet.
/// Pure when the probes are passed in, so the alert tests do not need Windows. A null answer means the read failed: the alert stays
/// as it is. An empty list means a restart is positively not pending.
/// The Agent's alert loop runs on Windows only, so this is not read on Linux (where the marker is <c>/var/run/reboot-required</c>).
/// </summary>
public static class PendingRestartSignals
{
    /// <summary>ConfigMgr writes this when its client has a reboot outstanding. <c>RebootPending</c> or <c>IsHardRebootPending</c> set.</summary>
    public const string SccmRebootDataKey = @"SOFTWARE\Microsoft\SMS\Mobile Client\Reboot Management\RebootData";

    /// <summary>The Client SDK's registry copy of the same flag, when the client has written one. The WMI method is not called.</summary>
    public const string ClientSdkKey = @"SOFTWARE\Microsoft\CCM\ClientSDK";

    public const string RebootPendingValue = "RebootPending";
    public const string HardRebootPendingValue = "IsHardRebootPending";
    public const string SccmReason = "Configuration Manager (SCCM)";

    public const string ComputerNameKey = @"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName";
    public const string ActiveComputerNameKey = @"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName";
    public const string ComputerNameValue = "ComputerName";
    public const string ComputerRenameReason = "Pending computer rename";

    /// <summary>
    /// The reasons a restart is pending, in a stable order. Null when a probe threw and nothing pending was found, so a failed
    /// read is not mistaken for a restart that finished.
    /// </summary>
    public static IReadOnlyList<string>? Read(
        Func<string, bool>? hklmKeyExists = null,
        Func<string, string, bool>? hklmNonEmptyMultiString = null,
        Func<string, string, int?>? hklmDword = null,
        Func<string, string, string?>? hklmString = null)
    {
        var failed = false;
        bool KeyExists(string path) => Probe(hklmKeyExists, path, DefaultKeyExists, ref failed);
        bool HasMulti(string path, string name) => Probe(hklmNonEmptyMultiString, path, name, DefaultMulti, ref failed);
        int? Dword(string path, string name) => Probe(hklmDword, path, name, DefaultDword, ref failed);
        string? Text(string path, string name) => Probe(hklmString, path, name, DefaultString, ref failed);

        var reasons = new List<string>();
        foreach (var reason in PendingUpdates.ReadRegistryRebootReasons(KeyExists, HasMulti))
            Add(reasons, reason);
        // The maintenance check reads PendingFileRenameOperations. The session manager's second list means the same thing.
        if (HasMulti(PendingUpdates.SessionManagerKey, PendingUpdates.PendingFileRenameValue2))
            Add(reasons, PendingUpdates.PendingFileRenameReason);
        if (Flag(Dword, SccmRebootDataKey, RebootPendingValue) || Flag(Dword, SccmRebootDataKey, HardRebootPendingValue)
            || Flag(Dword, ClientSdkKey, RebootPendingValue) || Flag(Dword, ClientSdkKey, HardRebootPendingValue))
            Add(reasons, SccmReason);

        var pendingName = Norm(Text(ComputerNameKey, ComputerNameValue));
        var activeName = Norm(Text(ActiveComputerNameKey, ComputerNameValue));
        if (pendingName.Length > 0 && activeName.Length > 0 && !string.Equals(pendingName, activeName, StringComparison.OrdinalIgnoreCase))
            Add(reasons, ComputerRenameReason);

        return reasons.Count == 0 && failed ? null : reasons;
    }

    private static void Add(List<string> reasons, string reason)
    {
        if (!reasons.Contains(reason, StringComparer.OrdinalIgnoreCase))
            reasons.Add(reason);
    }

    private static bool Flag(Func<string, string, int?> dword, string path, string name) => dword(path, name) is > 0;

    private static string Norm(string? value) => (value ?? "").Trim().TrimEnd('\0').Trim();

    private static T Probe<T>(Func<string, T>? given, string path, Func<string, T> fallback, ref bool failed)
    {
        try { return given is not null ? given(path) : fallback(path); }
        catch { failed = true; return default!; }
    }

    private static T Probe<T>(Func<string, string, T>? given, string path, string name, Func<string, string, T> fallback, ref bool failed)
    {
        try { return given is not null ? given(path, name) : fallback(path, name); }
        catch { failed = true; return default!; }
    }

    private static bool DefaultKeyExists(string path)
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(path, writable: false);
        return key is not null;
    }

    private static bool DefaultMulti(string path, string name)
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(path, writable: false);
        return key?.GetValue(name) is string[] values && values.Any(s => !string.IsNullOrWhiteSpace(s));
    }

    private static int? DefaultDword(string path, string name)
    {
        if (!OperatingSystem.IsWindows()) return null;
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(path, writable: false);
        return key?.GetValue(name) switch
        {
            int i => i,
            long l => l > int.MaxValue ? int.MaxValue : (int)l,
            string s when int.TryParse(s, out var n) => n,
            string s when bool.TryParse(s, out var flag) => flag ? 1 : 0,
            _ => null,
        };
    }

    private static string? DefaultString(string path, string name)
    {
        if (!OperatingSystem.IsWindows()) return null;
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(path, writable: false);
        return key?.GetValue(name) as string;
    }
}
