using System.Runtime.CompilerServices;
using Bunit;

namespace RemotePCDiagnostics.Tests;

internal static class BunitTestSetup
{
    [ModuleInitializer]
    internal static void Configure()
    {
        // Prevent ThreadPool starvation when hundreds of bUnit tests run in parallel on 4-core CI runners or under Coverlet.
        ThreadPool.GetMinThreads(out var workers, out var io);
        ThreadPool.SetMinThreads(Math.Max(workers, Environment.ProcessorCount * 4), io);

        // bUnit's default 1s WaitForAssertion timeout is too tight under parallel CI + Coverlet load.
        BunitContext.DefaultWaitTimeout = TimeSpan.FromSeconds(5);

        // The expected texts are written for Windows; without this they read "Ubuntu" when the suite runs on Linux.
        Core.Localization.OsTerminology.KeepWindowsWording = true;
    }
}
