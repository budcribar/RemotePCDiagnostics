using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.Session;

/// <summary><see cref="AgentScripts.SignInNotice"/>: takes Windows' sign-in notice off for one restart, or puts it back.</summary>
public sealed record SignInNoticeAction(string Verb) : AgentNativeAction
{
    public const string SetAside = "set_aside", Restore = "restore";

    public static bool IsVerb(string? verb) => verb is SetAside or Restore;
}

/// <summary>One of the two registry values the notice is made of. <paramref name="MultiLine"/> is a REG_MULTI_SZ, whose lines are joined with '\n'.</summary>
public sealed record SignInNoticeValue(
    [property: JsonPropertyName("text")] string Text,
    [property: JsonPropertyName("multiLine")] bool MultiLine = false);

/// <summary>Where Windows keeps the notice. The Agent reads and writes it (HKLM); tests use a fake.</summary>
public interface ISignInNoticeStore
{
    /// <summary>A notice in the Policies key: a security policy's, which this app leaves alone.</summary>
    bool HasPolicyNotice();
    SignInNoticeValue? Read(string name);
    void Write(string name, SignInNoticeValue value);
}

/// <summary>
/// Windows signs nobody in after a restart until someone at the PC presses OK on its sign-in notice (LegalNoticeCaption/Text), so a remote
/// restart would wait there. The Agent service blanks the notice before the restart and puts it back once someone is signed in. The notice
/// is saved in the protected state folder before it is blanked, and it also comes back when nobody signs in, or the restart doesn't happen,
/// within <see cref="MaxAside"/>, and when the Agent is removed.
/// </summary>
[Simulation.HardwareAccess]
public sealed class AgentSignInNotice(ISignInNoticeStore store, string journalPath, Func<TimeSpan>? uptime = null,
    Func<DateTimeOffset>? now = null, ILogger? log = null)
{
    public const string JournalFile = "sign-in-notice.json";
    public static readonly IReadOnlyList<string> ValueNames = ["LegalNoticeCaption", "LegalNoticeText"];
    /// <summary>Longest the notice stays off: before the restart, and again from Windows' start.</summary>
    public static readonly TimeSpan MaxAside = TimeSpan.FromMinutes(15);

    /// <summary>The values that were blanked, and when. The uptime tells a restart apart without trusting the PC's clock alone.</summary>
    public sealed record Journal(
        [property: JsonPropertyName("values")] IReadOnlyDictionary<string, SignInNoticeValue> Values,
        [property: JsonPropertyName("setAsideUtc")] DateTimeOffset SetAsideUtc,
        [property: JsonPropertyName("uptimeSeconds")] double UptimeSeconds);

    private readonly object _gate = new();
    private TimeSpan Uptime() => (uptime ?? (() => TimeSpan.FromMilliseconds(Environment.TickCount64)))();
    private DateTimeOffset Now() => (now ?? (() => DateTimeOffset.UtcNow))();

    public ProcessResult Run(SignInNoticeAction action)
    {
        lock (_gate)
            return action.Verb == SignInNoticeAction.SetAside ? SetAside() : Restore("asked to");
    }

    /// <summary>Puts the notice back when it's time: someone signed in after the restart, or nothing happened for too long.</summary>
    public void RestoreIfDue(Func<bool> someoneSignedIn)
    {
        lock (_gate)
        {
            if (ReadJournal() is not { } journal) return;
            var up = Uptime();
            var restarted = up.TotalSeconds < journal.UptimeSeconds || journal.SetAsideUtc < Now() - up - TimeSpan.FromMinutes(1);
            if (restarted && someoneSignedIn()) Restore("someone signed in after the restart");
            else if (restarted && up > MaxAside) Restore("nobody signed in after the restart");
            else if (!restarted && up.TotalSeconds - journal.UptimeSeconds > MaxAside.TotalSeconds) Restore("the PC didn't restart");
        }
    }

    private ProcessResult SetAside()
    {
        // A notice still off from an earlier restart comes back first, so its text is never replaced by the blank one.
        if (File.Exists(journalPath) && Restore("another restart was asked for") is { ExitCode: not 0 } failed) return failed;
        if (store.HasPolicyNotice())
            return WindowsAgentNativeOps.Failed("A security policy sets the sign-in notice, so it stays on.");

        var values = new Dictionary<string, SignInNoticeValue>();
        foreach (var name in ValueNames)
            if (store.Read(name) is { } value && WindowsRestart.HasText(value.Text)) values[name] = value;
        if (values.Count == 0) return WindowsAgentNativeOps.Ok();

        if (!SaveJournal(new(values, Now(), Uptime().TotalSeconds)))
            return WindowsAgentNativeOps.Failed("The Agent couldn't save the sign-in notice, so it stays on.");
        try
        {
            foreach (var (name, value) in values) store.Write(name, value with { Text = "" });
        }
        catch (Exception ex)
        {
            Restore("it couldn't be taken off");
            return WindowsAgentNativeOps.Failed("The Agent couldn't take the sign-in notice off: " + ex.Message);
        }
        log.Info("[sign-in-notice] Took the Windows sign-in notice off for a restart.");
        return WindowsAgentNativeOps.Ok();
    }

    private ProcessResult Restore(string why)
    {
        if (!File.Exists(journalPath)) return WindowsAgentNativeOps.Ok();
        if (ReadJournal() is not { } journal) return WindowsAgentNativeOps.Failed("The Agent couldn't read the saved sign-in notice.");
        try
        {
            // A notice someone set in the meantime is newer than the saved one and stays.
            var replaced = ValueNames.Any(name => WindowsRestart.HasText(store.Read(name)?.Text)
                && (!journal.Values.TryGetValue(name, out var saved) || store.Read(name) != saved));
            if (!replaced)
                foreach (var name in ValueNames)
                    if (journal.Values.TryGetValue(name, out var value)) store.Write(name, value);
            File.Delete(journalPath);
            log.Info(replaced ? "[sign-in-notice] A new sign-in notice was set meanwhile; kept that one."
                : $"[sign-in-notice] Put the Windows sign-in notice back ({why}).");
            return WindowsAgentNativeOps.Ok();
        }
        catch (Exception ex)
        {
            log.Warn($"[sign-in-notice] Couldn't put the sign-in notice back; it's kept in {journalPath} to try again: {ex.Message}");
            return WindowsAgentNativeOps.Failed("The Agent couldn't put the sign-in notice back: " + ex.Message);
        }
    }

    private Journal? ReadJournal()
    {
        if (!File.Exists(journalPath)) return null;
        try { return JsonSerializer.Deserialize<Journal>(File.ReadAllText(journalPath)) is { Values: not null } journal ? journal : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            log.Warn($"[sign-in-notice] Couldn't read {journalPath}: {ex.Message}");
            return null;
        }
    }

    /// <summary>On disk (flushed) and readable before the first value is blanked.</summary>
    private bool SaveJournal(Journal journal)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(journalPath)!);
            var temp = journalPath + ".tmp";
            using (var file = File.Create(temp))
            {
                JsonSerializer.Serialize(file, journal);
                file.Flush(flushToDisk: true);
            }
            try { AtomicFile.MoveWithRetry(temp, journalPath, overwrite: true); }
            finally { try { if (File.Exists(temp)) File.Delete(temp); } catch { } }
            return ReadJournal() is { } read && journal.Values.All(v => read.Values.TryGetValue(v.Key, out var saved) && saved == v.Value);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log.Warn($"[sign-in-notice] Couldn't save {journalPath}: {ex.Message}");
            return false;
        }
    }

    // ---- the PC's own ----
    private static AgentSignInNotice? _service;

    [SupportedOSPlatform("windows")]
    private static AgentSignInNotice OnThisPc(ILogger? log) => new(new WindowsSignInNoticeStore(), ProtectedState.PathFor(JournalFile), log: log);

    /// <summary>The app's request. Only the installed Agent service takes a notice off: a helper that ends with the app couldn't put it back.</summary>
    [SupportedOSPlatform("windows")]
    internal static ProcessResult RunOnThisPc(SignInNoticeAction action)
    {
        if (Volatile.Read(ref _service) is { } service) return service.Run(action);
        return action.Verb == SignInNoticeAction.Restore
            ? OnThisPc(null).Run(action)
            : WindowsAgentNativeOps.Failed("The sign-in notice can only be taken off while the Agent service is installed and running.");
    }

    /// <summary>The Agent service's watch, for as long as it runs. A stop (which a restart causes) leaves the notice as it is.</summary>
    [SupportedOSPlatform("windows")]
    public static async Task WatchAsync(Func<bool> someoneSignedIn, ILogger? log, CancellationToken ct)
    {
        var service = OnThisPc(log);
        Volatile.Write(ref _service, service);
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));
            do
            {
                try { service.RestoreIfDue(someoneSignedIn); }
                catch (Exception ex) { log.Warn("[sign-in-notice] " + ex.Message); }
            }
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
        }
        finally { Volatile.Write(ref _service, null); }
    }

    /// <summary>Before the Agent is removed: nothing would put the notice back afterwards. False when it couldn't be put back.</summary>
    [SupportedOSPlatform("windows")]
    public static bool RestoreBeforeRemoval() => OnThisPc(null).Run(new(SignInNoticeAction.Restore)).ExitCode == 0;
}

/// <summary>The notice in HKLM: Winlogon, where a person or a setup tool puts it, and Policies\System, which a security policy writes.</summary>
[SupportedOSPlatform("windows")]
[Simulation.HardwareAccess]
public sealed class WindowsSignInNoticeStore : ISignInNoticeStore
{
    public bool HasPolicyNotice()
    {
        using var key = Registry.LocalMachine.OpenSubKey(WindowsRestart.PolicyKey);
        return AgentSignInNotice.ValueNames.Any(name => WindowsRestart.IsNotice(key?.GetValue(name)));
    }

    public SignInNoticeValue? Read(string name)
    {
        using var key = Registry.LocalMachine.OpenSubKey(WindowsRestart.WinlogonKey);
        return key?.GetValue(name) switch
        {
            string text => new(text),
            string[] lines => new(string.Join('\n', lines), MultiLine: true),
            _ => null,
        };
    }

    public void Write(string name, SignInNoticeValue value)
    {
        using var key = Registry.LocalMachine.OpenSubKey(WindowsRestart.WinlogonKey, writable: true)
            ?? throw new InvalidOperationException("The Winlogon key is missing.");
        if (value.MultiLine) key.SetValue(name, value.Text.Length == 0 ? [] : value.Text.Split('\n'), RegistryValueKind.MultiString);
        else key.SetValue(name, value.Text, RegistryValueKind.String);
        key.Flush();
    }
}
