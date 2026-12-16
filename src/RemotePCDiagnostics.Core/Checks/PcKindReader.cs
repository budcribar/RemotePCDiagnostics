using System.Text.Json;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Core.Checks;

/// <summary>Asks Windows what kind of PC this is, so it follows the shop's test list for that kind.</summary>
public static class PcKindReader
{
    public const string ChassisSql = "SELECT ChassisTypes FROM Win32_SystemEnclosure";
    public const string GraphicsSql = "SELECT Name FROM Win32_VideoController";

    /// <summary>False when Windows couldn't be asked (the Agent isn't connected yet): try again later. The kind is null when Windows doesn't know.</summary>
    public static async Task<(bool Answered, string? Kind)> ReadAsync(IWmiSource wmi, CancellationToken ct = default)
    {
        var cases = await wmi.QueryAsync(@"root\cimv2", ChassisSql, ct).ConfigureAwait(false);
        if (cases.Rows is null) return (false, null);
        var cards = await wmi.QueryAsync(@"root\cimv2", GraphicsSql, ct).ConfigureAwait(false);
        if (cards.Rows is null) return (false, null);
        return (true, PcKinds.From(cases.Rows.SelectMany(ChassisTypes), cards.Rows.Select(r => r.Str("Name"))));
    }

    private static IEnumerable<int> ChassisTypes(WmiRow row)
    {
        if (!row.Values.TryGetValue("ChassisTypes", out var v)) return [];
        if (v.ValueKind == JsonValueKind.Array)
            return v.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out _)).Select(e => e.GetInt32()).ToList();
        return v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var one) ? [one] : [];
    }

    /// <summary>
    /// Finds out once per start, in the background, and tells <paramref name="settings"/>. When the Agent isn't connected yet it asks again
    /// each time <paramref name="agent"/> changes.
    /// </summary>
    public static void Start(TestSettingsService settings, IWmiSource wmi, Session.IElevationContext? agent, ILogger? log = null)
    {
        var busy = 0;
        var done = 0;
        void Try()
        {
            if (Volatile.Read(ref done) != 0 || Interlocked.Exchange(ref busy, 1) != 0) return;
            _ = Task.Run(async () =>
            {
                try
                {
                    var (answered, kind) = await ReadAsync(wmi).ConfigureAwait(false);
                    if (!answered) return;
                    Volatile.Write(ref done, 1);
                    if (agent is not null) agent.Changed -= Try;
                    log.Info($"This PC's kind for the shop's test lists: {kind ?? "unknown"}");
                    settings.SetPcKind(kind);
                }
                catch (Exception ex) { log.Warn($"Couldn't find out what kind of PC this is: {ex.Message}"); }
                finally { Volatile.Write(ref busy, 0); }
            });
        }
        if (agent is not null) agent.Changed += Try;
        Try();
    }
}
