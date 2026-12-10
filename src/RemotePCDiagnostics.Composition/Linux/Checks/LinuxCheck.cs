using System.Globalization;
using System.Text.Json;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// A check's Linux version. Each one has the Windows check's name and id (so Admin, the AI technician, History and the reports address it the
/// same way) and its own reading of Linux: the journal, systemd, the package manager, sysfs. The Windows checks stay as they are;
/// <see cref="LinuxChecks"/> picks which one runs.
/// </summary>
public abstract class LinuxCheck(LinuxSystemFiles files, SystemCommandRunner? commands, ILogger? log) : AreaModuleBase(log)
{
    public static readonly TimeSpan ToolTimeout = TimeSpan.FromSeconds(20);

    protected LinuxSystemFiles Files { get; } = files;
    protected SystemCommandRunner? Commands { get; } = commands;

    /// <summary>A tool's output, or null when it isn't installed, failed to start or timed out. <paramref name="okExitCodes"/> defaults to 0.</summary>
    protected async Task<string?> RunAsync(string tool, IReadOnlyList<string> args, CancellationToken ct, params int[] okExitCodes)
    {
        if (Commands is null) return null;
        var res = await Commands.RunAsync(tool, args, ToolTimeout, ct).ConfigureAwait(false);
        if (res is null || res.TimedOut) return null;
        return res.ExitCode == 0 || okExitCodes.Contains(res.ExitCode) ? res.StdOut : null;
    }

    /// <summary>The full result, for tools whose exit code or error text matters.</summary>
    protected Task<Core.Osquery.ProcessResult?> RunRawAsync(string tool, IReadOnlyList<string> args, CancellationToken ct) =>
        Commands is null ? Task.FromResult<Core.Osquery.ProcessResult?>(null) : Commands.RunAsync(tool, args, ToolTimeout, ct);

    protected static string When(DateTimeOffset t) => t.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    protected static string SortKey(DateTimeOffset t) => t.UtcTicks.ToString("D20", CultureInfo.InvariantCulture);
}

/// <summary>One journal entry, from <c>journalctl -o json</c>.</summary>
/// <param name="Priority">syslog priority: 0 emergency, 1 alert, 2 critical, 3 error, 4 warning.</param>
public sealed record JournalEntry(DateTimeOffset Time, int Priority, string Source, string Message, string Unit, bool Kernel);

/// <summary>Reads the systemd journal through <c>journalctl</c>, which every member of the adm or systemd-journal group may read in full.</summary>
public static class LinuxJournal
{
    /// <summary>journalctl's hint when it shows only this user's own entries.</summary>
    public const string PartialHint = "not seeing messages from other users and the system";

    public const string PartialNotice = "Only this user's own log entries could be read. Add the user to the adm group (sudo usermod -aG adm <user>, then sign in again) so the whole system log is checked.";

    /// <summary>Parses journalctl's one-JSON-object-per-line output; malformed lines are skipped.</summary>
    public static IReadOnlyList<JournalEntry> Parse(string output)
    {
        var list = new List<JournalEntry>();
        foreach (var line in output.Split('\n'))
        {
            if (line.Length < 2 || line[0] != '{') continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                var e = doc.RootElement;
                var usec = Str(e, "__REALTIME_TIMESTAMP");
                if (!long.TryParse(usec, NumberStyles.Integer, CultureInfo.InvariantCulture, out var us)) continue;
                var priority = int.TryParse(Str(e, "PRIORITY"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) ? p : 6;
                var kernel = Str(e, "_TRANSPORT") == "kernel";
                var source = kernel ? "kernel" : First(Str(e, "SYSLOG_IDENTIFIER"), Str(e, "_COMM"), Str(e, "_SYSTEMD_UNIT"), "unknown");
                list.Add(new JournalEntry(DateTimeOffset.FromUnixTimeMilliseconds(us / 1000), priority, source, Message(e), Str(e, "_SYSTEMD_UNIT") ?? "", kernel));
            }
            catch (JsonException) { }
        }
        return list;
    }

    private static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static string First(params string?[] s) => s.FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)) ?? "";

    /// <summary>MESSAGE is a string, or an array of bytes when it isn't valid UTF-8.</summary>
    private static string Message(JsonElement e)
    {
        if (!e.TryGetProperty("MESSAGE", out var m)) return "";
        if (m.ValueKind == JsonValueKind.String) return m.GetString()?.Trim() ?? "";
        if (m.ValueKind == JsonValueKind.Array)
            return System.Text.Encoding.UTF8.GetString(m.EnumerateArray().Where(b => b.ValueKind == JsonValueKind.Number).Select(b => (byte)b.GetInt32()).ToArray()).Trim();
        return "";
    }

    /// <summary>A message with its numbers taken out, so the same error from different processes groups together.</summary>
    public static string GroupKey(string message)
    {
        var sb = new System.Text.StringBuilder(message.Length);
        var lastDigit = false;
        foreach (var c in message)
        {
            if (char.IsAsciiDigit(c)) { if (!lastDigit) sb.Append('#'); lastDigit = true; }
            else { sb.Append(c); lastDigit = false; }
        }
        return sb.ToString();
    }
}
