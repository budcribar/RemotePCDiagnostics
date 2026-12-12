using System.Runtime.InteropServices;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Host.Gpu;

/// <summary>
/// GPU utilization from the "\GPU Engine(*)\Utilization Percentage" counters (what Task Manager shows), for one adapter.
/// Works on any WDDM 2 driver, including Qualcomm Adreno on ARM64, where the vendor sensor libraries report nothing.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.HardwareAccess]
internal sealed class PdhGpuLoadSampler : IGpuLoadSampler
{
    private IntPtr _query;
    private readonly IntPtr _counter;
    private readonly string? _luidToken;

    /// <param name="luidToken">From <see cref="GpuUtilization.LuidToken"/>; null counts every adapter.</param>
    public PdhGpuLoadSampler(string? luidToken)
    {
        _luidToken = luidToken;
        if (PdhOpenQuery(null, IntPtr.Zero, out _query) != 0) throw new InvalidOperationException("PdhOpenQuery failed");
        if (PdhAddEnglishCounter(_query, @"\GPU Engine(*)\Utilization Percentage", IntPtr.Zero, out _counter) != 0)
        {
            PdhCloseQuery(_query);
            _query = IntPtr.Zero;
            throw new InvalidOperationException("No GPU Engine utilization counters.");
        }
        // Prime the rate counter so the first real sample has a baseline.
        _ = PdhCollectQueryData(_query);
    }

    public double? Sample()
    {
        var query = Volatile.Read(ref _query);
        if (query == IntPtr.Zero || PdhCollectQueryData(query) != 0) return null;
        uint size = 0;
        var status = PdhGetFormattedCounterArray(_counter, PdhFmtDouble | PdhFmtNoCap100, ref size, out var count, IntPtr.Zero);
        if (status != PdhMoreData || size == 0) return null;
        var buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (PdhGetFormattedCounterArray(_counter, PdhFmtDouble | PdhFmtNoCap100, ref size, out count, buffer) != 0) return null;
            var items = new List<(string, double)>((int)count);
            var itemSize = Marshal.SizeOf<PdhFmtCounterValueItem>();
            for (var i = 0; i < count; i++)
            {
                var item = Marshal.PtrToStructure<PdhFmtCounterValueItem>(buffer + i * itemSize);
                if (item.Status is not (0 or 1)) continue; // PDH_CSTATUS_VALID_DATA / NEW_DATA
                if (Marshal.PtrToStringUni(item.Name) is { Length: > 0 } name) items.Add((name, item.Value));
            }
            return GpuUtilization.Busiest(items, _luidToken);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    public void Dispose()
    {
        var query = Interlocked.Exchange(ref _query, IntPtr.Zero);
        if (query != IntPtr.Zero) PdhCloseQuery(query);
    }

    private const uint PdhFmtDouble = 0x00000200, PdhFmtNoCap100 = 0x00008000, PdhMoreData = 0x800007D2;

    [StructLayout(LayoutKind.Sequential)]
    private struct PdhFmtCounterValueItem { public IntPtr Name; public uint Status; public uint Pad; public double Value; }

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)] private static extern uint PdhOpenQuery(string? source, IntPtr user, out IntPtr query);
    [DllImport("pdh.dll", CharSet = CharSet.Unicode, EntryPoint = "PdhAddEnglishCounterW")] private static extern uint PdhAddEnglishCounter(IntPtr query, string path, IntPtr user, out IntPtr counter);
    [DllImport("pdh.dll")] private static extern uint PdhCollectQueryData(IntPtr query);
    [DllImport("pdh.dll", CharSet = CharSet.Unicode, EntryPoint = "PdhGetFormattedCounterArrayW")]
    private static extern uint PdhGetFormattedCounterArray(IntPtr counter, uint format, ref uint bufferSize, out uint itemCount, IntPtr items);
    [DllImport("pdh.dll")] private static extern uint PdhCloseQuery(IntPtr query);
}
