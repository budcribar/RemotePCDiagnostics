using System.Diagnostics;

namespace RemotePCDiagnostics.Core.Osquery;

/// <summary>Outcome of a finished (or abandoned) child process.</summary>
public sealed record ProcessResult(int ExitCode, string StdOut, string StdErr, bool TimedOut = false);

/// <summary>Abstraction over starting a process so the runner can be tested without osqueryi.</summary>
public interface IProcessLauncher
{
    Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken);

    /// <summary>
    /// Runs the process with <paramref name="workingDirectory"/> as its current directory when the launcher can.
    /// The default ignores the directory and calls <see cref="RunAsync(string, IReadOnlyList{string}, TimeSpan, CancellationToken)"/>.
    /// </summary>
    Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken, string? workingDirectory)
        => RunAsync(fileName, arguments, timeout, cancellationToken);

    /// <summary>
    /// Runs the process and invokes <paramref name="outputLine"/> as stdout lines arrive when the launcher supports streaming.
    /// The default ignores <paramref name="outputLine"/> and calls <see cref="RunAsync(string, IReadOnlyList{string}, TimeSpan, CancellationToken)"/>.
    /// </summary>
    Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken, Action<string>? outputLine)
        => RunAsync(fileName, arguments, timeout, cancellationToken);
}

/// <summary>Starts a real process with no console window, capturing stdout and stderr. Refuses while the app simulates a PC.</summary>
[Simulation.HardwareAccess]
public sealed class SystemProcessLauncher : IProcessLauncher
{
    public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken) =>
        RunAsync(fileName, arguments, timeout, cancellationToken, outputLine: null, workingDirectory: null);

    Task<ProcessResult> IProcessLauncher.RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken, string? workingDirectory) =>
        RunAsync(fileName, arguments, timeout, cancellationToken, outputLine: null, workingDirectory: workingDirectory);

    public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout,
        CancellationToken cancellationToken, Action<string>? outputLine) =>
        RunAsync(fileName, arguments, timeout, cancellationToken, outputLine, workingDirectory: null);

    internal static ProcessStartInfo BuildStartInfo(string fileName, IReadOnlyList<string> arguments, string? workingDirectory)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            // Redirect stdin as well as stdout/stderr and close it immediately after Start():
            // when stdout/stderr are redirected with RedirectStandardInput=false, .NET sets STARTF_USESTDHANDLES and
            // inherits/duplicates the parent's STD_INPUT_HANDLE. In a detached console service/helper (after FreeConsole),
            // a recycled or non-duplicable handle slot makes CreateProcess/DuplicateHandle fail with ERROR_NOT_SUPPORTED (50).
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            // Callers that name a directory (the developer build temp folder) must not inherit the
            // executable's folder: that is often Program Files, which a non-elevated build cannot write.
            WorkingDirectory = !string.IsNullOrWhiteSpace(workingDirectory)
                ? workingDirectory
                : Path.GetDirectoryName(fileName) ?? "",
        };
        foreach (var a in arguments) psi.ArgumentList.Add(a);
        if (OperatingSystem.IsWindows())
        {
            var leaf = Path.GetFileName(fileName);
            if (string.Equals(leaf, "sfc.exe", StringComparison.OrdinalIgnoreCase))
            {
                // sfc.exe writes UTF-16LE to redirected stdout/stderr; reading it with the OEM code page
                // or UTF-8 corrupts non-ASCII characters (e.g. German umlauts, Japanese, Chinese).
                psi.StandardOutputEncoding = System.Text.Encoding.Unicode;
                psi.StandardErrorEncoding = System.Text.Encoding.Unicode;
            }
            else if (IsWindowsOemConsoleTool(leaf) && TryGetWindowsOemEncoding() is { } oem)
            {
                // Built-in Windows console tools emit the system OEM code page (e.g. CP850 on de-DE,
                // CP932 on ja-JP, CP936 on zh-CN). Without setting StandardOutputEncoding, .NET GUI/service
                // processes default to UTF-8 and corrupt non-ASCII output (ä/ö/ü/ß, CJK).
                psi.StandardOutputEncoding = oem;
                psi.StandardErrorEncoding = oem;
            }
        }
        else if (OperatingSystem.IsLinux())
        {
            var leaf = Path.GetFileName(fileName);
            if (string.Equals(leaf, "apt-get", StringComparison.Ordinal) || string.Equals(leaf, "dpkg", StringComparison.Ordinal))
            {
                psi.Environment["DEBIAN_FRONTEND"] = "noninteractive";
                psi.Environment["APT_LISTCHANGES_FRONTEND"] = "none";
                psi.Environment["NEEDRESTART_MODE"] = "a";
            }
        }
        return psi;
    }

    public async Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout,
        CancellationToken cancellationToken, Action<string>? outputLine, string? workingDirectory)
    {
        var psi = BuildStartInfo(fileName, arguments, workingDirectory);

        using var p = new Process { StartInfo = psi };
        p.Start();
        try { p.PriorityClass = ProcessPriorityClass.BelowNormal; } catch { /* child exited or OS denied */ }
        try { p.StandardInput.Close(); } catch { /* child exited or pipe already closed */ }
        var stdout = outputLine is null ? p.StandardOutput.ReadToEndAsync(CancellationToken.None)
            : ReadOutputAsync(p.StandardOutput, outputLine);
        var stderr = p.StandardError.ReadToEndAsync(CancellationToken.None);

        using var timeoutCts = new CancellationTokenSource(timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        try
        {
            await p.WaitForExitAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try { p.Kill(entireProcessTree: true); } catch { /* already exited */ }
            _ = SafeRead(stdout);
            var err = await SafeRead(stderr).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            return new ProcessResult(-1, "", err, TimedOut: true);
        }
        return new ProcessResult(p.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false));
    }

    private static async Task<string> ReadOutputAsync(StreamReader reader, Action<string> outputLine)
    {
        var output = new System.Text.StringBuilder();
        while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
        {
            output.AppendLine(line);
            outputLine(line);
        }
        return output.ToString();
    }

    private static async Task<string> SafeRead(Task<string> t)
    {
        try { return await t.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { return ""; }
    }

    private static readonly HashSet<string> WindowsOemTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "netsh.exe", "powercfg.exe", "w32tm.exe", "pnputil.exe", "fsutil.exe",
        "vssadmin.exe", "sc.exe", "net.exe", "dism.exe", "bcdedit.exe",
        "chkdsk.exe", "ipconfig.exe", "arp.exe", "route.exe", "ping.exe",
        "schtasks.exe", "reg.exe", "manage-bde.exe", "secedit.exe",
        "powershell.exe", // Windows PowerShell writes redirected output in its hidden console's code page, which is the OEM one
    };

    private static bool IsWindowsOemConsoleTool(string? leaf) =>
        !string.IsNullOrEmpty(leaf) && WindowsOemTools.Contains(leaf);

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern uint GetOEMCP();

    private static int _codePagesRegistered;

    internal static System.Text.Encoding? TryGetWindowsOemEncoding()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            if (Interlocked.Exchange(ref _codePagesRegistered, 1) == 0)
                System.Text.Encoding.RegisterProvider(System.Text.CodePagesEncodingProvider.Instance);
            var cp = (int)GetOEMCP();
            return cp > 0 ? System.Text.Encoding.GetEncoding(cp) : null;
        }
        catch
        {
            return null;
        }
    }
}
