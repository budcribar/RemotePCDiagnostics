using System.Text.Json;
using System.Text.Json.Nodes;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Drivers;
using static RemotePCDiagnostics.Commands.DiagnosticQuerySupport;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// Windows implementation of AT-19 focused read-only diagnostic query commands (<see cref="IDiagnosticsQueryCommands"/>).
/// Every method is strictly read-only, routes OS queries through <see cref="SystemCommandRunner"/> (PowerShell / admin tools),
/// enforces the 64 KiB whole-row JSON budget, and masks user paths / secrets before leaving the PC.
/// </summary>
public sealed partial class WindowsDiagnosticsQueryCommands(
    SystemCommandRunner commands,
    VendorDriverUpdates? vendorDrivers = null,
    TimeSpan? catalogColdWait = null,
    TimeSpan? catalogCacheTtl = null,
    VendorDriverInstallLog? vendorInstalls = null,
    string? setupApiLogPathOverride = null) : IDiagnosticsQueryCommands
{
    private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(18);
    private readonly VendorDriverUpdates? _vendorDrivers = vendorDrivers;
    private readonly VendorDriverInstallLog? _vendorInstalls = vendorInstalls;
    private readonly string? _setupApiLogPathOverride = setupApiLogPathOverride;
    private readonly TimeSpan _catalogColdWait = catalogColdWait ?? TimeSpan.FromSeconds(8);
    private readonly TimeSpan _catalogCacheTtl = catalogCacheTtl ?? TimeSpan.FromHours(12);

    /// <summary>Runs a read-only PowerShell script returning JSON (object or array), parsing the stdout safely.</summary>
    private async Task<(JsonDocument? Doc, bool TimedOut, string? Error)> RunPsJsonAsync(string script, CancellationToken ct, TimeSpan? timeout = null)
    {
        var res = await commands.RunPowerShellAsync(script, timeout ?? QueryTimeout, ct).ConfigureAwait(false);
        if (res is null)
            return (null, true, "Command did not finish within the query timeout.");
        var stdout = (res.StdOut ?? "").Trim();
        if (string.IsNullOrEmpty(stdout))
            return (null, false, res.ExitCode == 0 ? null : FirstLine(res.StdErr) ?? $"Exited with code {res.ExitCode}.");

        // Strip any stray progress/warning lines before the first JSON token.
        var idxObj = stdout.IndexOf('{');
        var idxArr = stdout.IndexOf('[');
        var start = idxObj < 0 ? idxArr : idxArr < 0 ? idxObj : Math.Min(idxObj, idxArr);
        if (start > 0)
            stdout = stdout[start..];

        try
        {
            return (JsonDocument.Parse(stdout), false, null);
        }
        catch (JsonException ex)
        {
            return (null, false, $"Could not parse JSON output: {ex.Message}");
        }
    }

    private static string PsQuote(string s) => "'" + s.Replace("'", "''") + "'";

    public Task<DiagnosticsQueryReply> RpcdLogsAsync(RpcdLogsRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(RpcdLogReader.Read(request));
}
