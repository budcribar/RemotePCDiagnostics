namespace RemotePCDiagnostics.Core.DataSources;

/// <summary>
/// Lists the installed drivers from <paramref name="read"/>, which asks Windows directly, and from <paramref name="wmi"/> only when that
/// fails: Win32_PnPSignedDriver gives the same list but has taken almost a minute on some PCs. Answers the driver list query only; its rows
/// have every column, whatever the query asks for.
/// </summary>
public sealed class DriverListSource(Func<CancellationToken, IReadOnlyList<WmiRow>> read, IWmiSource wmi, ILogger? log = null, TimeSpan? limit = null) : IWmiSource
{
    /// <summary>How long the direct read may take. With <see cref="WmiLimit"/> it adds up to <see cref="SystemWmiSource.DriverListTimeout"/>.</summary>
    public static readonly TimeSpan ReadLimit = TimeSpan.FromSeconds(25);

    /// <summary>What is left for WMI when the direct read used all its time.</summary>
    public static readonly TimeSpan WmiLimit = SystemWmiSource.DriverListTimeout - ReadLimit;

    private readonly TimeSpan _limit = limit ?? ReadLimit;

    /// <summary>The drivers of this PC.</summary>
    public static DriverListSource ForThisPc(ILogger? log) =>
        new(ct => InstalledDriverReader.Read(log, ct), new SystemWmiSource(log, WmiLimit), log);

    public async Task<WmiQueryResult> QueryAsync(string wmiNamespace, string wql, CancellationToken ct = default)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            var rows = await Task.Run(() => read(stop.Token), stop.Token).WaitAsync(_limit, ct).ConfigureAwait(false);
            // Every PC has drivers, so an empty list means the read didn't work.
            if (rows.Count > 0) return new(wmiNamespace, wql, rows);
            log.Line("driver list: the direct read found no devices; asking WMI");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            log.Line($"driver list: the direct read failed ({ex.GetType().Name}: {ex.Message}); asking WMI");
        }
        stop.Cancel();
        return await wmi.QueryAsync(wmiNamespace, wql, ct).ConfigureAwait(false);
    }

    public void Invalidate() => wmi.Invalidate();
}
