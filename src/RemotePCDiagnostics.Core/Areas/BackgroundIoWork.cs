using System.Runtime.InteropServices;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Runs long-running synchronous filesystem scans (such as Large files &amp; folders and Duplicate files) on a dedicated
/// low-priority background thread with Windows background I/O mode (<c>THREAD_MODE_BACKGROUND_BEGIN</c>), so heavy full-drive
/// walks do not occupy ThreadPool workers or starve the UI / foreground I/O when running alongside tools like SFC.
/// </summary>
[SimulationAllowed("Lowers CPU and I/O priority on a dedicated background scan thread; does not read or modify PC state.")]
internal static class BackgroundIoWork
{
    private const int ThreadModeBackgroundBegin = 0x00010000;
    private const int ThreadModeBackgroundEnd = 0x00020000;

    public static Task<T> RunAsync<T>(string threadName, Func<T> work, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(work);
        if (ct.IsCancellationRequested)
            return Task.FromCanceled<T>(ct);

        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            var backgroundMode = false;
            try
            {
                if (OperatingSystem.IsWindows())
                    backgroundMode = SetThreadPriority(GetCurrentThread(), ThreadModeBackgroundBegin);

                ct.ThrowIfCancellationRequested();
                tcs.TrySetResult(work());
            }
            catch (OperationCanceledException oce)
            {
                tcs.TrySetCanceled(oce.CancellationToken.CanBeCanceled ? oce.CancellationToken : ct);
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
            finally
            {
                if (backgroundMode && OperatingSystem.IsWindows())
                    SetThreadPriority(GetCurrentThread(), ThreadModeBackgroundEnd);
            }
        })
        {
            IsBackground = true,
            Priority = ThreadPriority.BelowNormal,
            Name = threadName,
        };
        thread.Start();
        return tcs.Task;
    }

    [DllImport("kernel32.dll")]
    private static extern nint GetCurrentThread();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetThreadPriority(nint hThread, int nPriority);
}
