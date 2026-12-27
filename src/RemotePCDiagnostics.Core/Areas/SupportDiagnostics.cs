using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text.Json;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Scripts;

namespace RemotePCDiagnostics.Core.Areas;

public sealed record SupportEndpoint(string Host, Uri? Web);
public sealed record SupportObservation(string Name, string Result);
public sealed record DockDevice(string Id, string Kind, string Name, string? Status, string? Container, bool? Active, string? Connection = null);

/// <summary>On-demand observations for support calls. Outputs are held for the current view only.</summary>
public sealed class SupportDiagnostics(IProcessLauncher launcher, SystemCommandRunner? commands = null)
{
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(5);
    private static readonly HttpClient Http = new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseDefaultCredentials = false
    });

    public static bool TryEndpoint(string input, out SupportEndpoint endpoint)
    {
        endpoint = null!;
        var target = input.Trim();
        if (target.Length is 0 or > 2048 || target.Any(char.IsControl)) return false;
        if (target.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var parts = target[2..].Split('\\');
            if (parts.Length < 2 || parts[1].Length == 0 || Uri.CheckHostName(parts[0]) == UriHostNameType.Unknown) return false;
            endpoint = new(parts[0], null);
            return true;
        }
        if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") ||
            uri.HostNameType == UriHostNameType.Unknown || uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0)
            return false;
        endpoint = new(uri.IdnHost, uri);
        return true;
    }

    public static async Task<IReadOnlyList<SupportObservation>> ProbeAsync(SupportEndpoint endpoint, bool includeClock, CancellationToken ct)
    {
        var observations = new List<SupportObservation>();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(ProbeTimeout);
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(endpoint.Host, timeout.Token).ConfigureAwait(false);
            if (addresses.Length == 0) return [new("System DNS", "No address returned")];
            observations.Add(new("System DNS", "Address resolved"));
        }
        catch (SocketException) { return [new("System DNS", "Could not resolve the host")]; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return [new("System DNS", "Timed out")]; }

        timeout.CancelAfter(ProbeTimeout);
        await ProbeEndpointAsync(endpoint, includeClock, observations, timeout.Token, ct).ConfigureAwait(false);
        return observations;
    }

    private static async Task ProbeEndpointAsync(
        SupportEndpoint endpoint, bool includeClock, List<SupportObservation> observations, CancellationToken timeoutToken, CancellationToken ct)
    {
        var probe = endpoint.Web is null ? "SMB port 445" : "Web endpoint";
        try
        {
            if (endpoint.Web is { } uri)
            {
                await ProbeWebAsync(uri, probe, includeClock, observations, timeoutToken).ConfigureAwait(false);
            }
            else
            {
                using var client = new TcpClient();
                await client.ConnectAsync(endpoint.Host, 445, timeoutToken).ConfigureAwait(false);
                observations.Add(new(probe, "Server port reachable. Share access and credentials were not tested."));
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { observations.Add(new(probe, "Timed out")); }
        catch (HttpRequestException ex)
        {
            observations.Add(new(probe, ex.HttpRequestError == HttpRequestError.SecureConnectionError
                ? "TLS connection failed. Check the clock, certificate, or network inspection." : "No HTTP response was received."));
        }
        catch (SocketException) { observations.Add(new(probe, "Could not connect to the server port")); }
    }

    private static async Task ProbeWebAsync(
        Uri uri, string probe, bool includeClock, List<SupportObservation> observations, CancellationToken timeoutToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Head, uri);
        using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutToken).ConfigureAwait(false);
        observations.Add(new(probe, DescribeHttp(response.StatusCode)));
        if (includeClock)
        {
            var clock = uri.Scheme == "https" && response.Headers.Date is { } serverTime
                ? $"This PC differs from the HTTPS response time by about {Math.Abs((DateTimeOffset.UtcNow - serverTime).TotalSeconds):0} seconds"
                : "No HTTPS response time available";
            observations.Add(new("Clock comparison", clock));
        }
    }

    public static string DescribeHttp(HttpStatusCode status) => (int)status switch
    {
        401 => "HTTP 401. Authentication required or rejected for this anonymous request.",
        403 => "HTTP 403. The server denied this anonymous request.",
        405 or 501 => $"HTTP {(int)status}. The server responded but does not support this probe.",
        >= 200 and < 300 => $"HTTP {(int)status}. The endpoint responded to an anonymous request.",
        >= 300 and < 400 => $"HTTP {(int)status}. The endpoint redirected the request.",
        _ => $"HTTP {(int)status}. The server responded with an error."
    };

    public const string ClockNotSyncedText = "Windows reports that the clock is not synchronized";

    public async Task<IReadOnlyList<SupportObservation>> ReadWindowsSignInAsync(CancellationToken ct)
    {
        var join = ReadAsync(SystemCommandRunner.SystemTool("dsregcmd.exe"), ["/status"], ct);
        var clock = ReadAsync(SystemCommandRunner.SystemTool("w32tm.exe"), ["/query", "/status", "/verbose"], ct);
        var events = ReadAdminOrLocalAsync(WindowsEventLog.Wevtutil, WindowsEventLog.Arguments("Security",
            "*[System[EventID=4625 and TimeCreated[timediff(@SystemTime) <= 86400000]]]", 20), ct);
        await Task.WhenAll(join, clock, events).ConfigureAwait(false);
        var observations = ParseJoin(await join.ConfigureAwait(false)).ToList();
        observations.Add(new("Windows time service", DescribeClock(await clock.ConfigureAwait(false))));
        var raw = await events.ConfigureAwait(false);
        try
        {
            var rows = raw is null ? null : WindowsEventLog.Parse(raw, "Security");
            if (rows is not { Count: > 0 })
                observations.Add(new("Recent Windows logon failures", rows is null ? "Security log unavailable" : "None recorded in the last 24 hours"));
            else
                observations.AddRange(rows.Select(e => new SupportObservation("Windows logon failure",
                    $"{WindowsEventLog.FormatTime(e.Time)} · status {Code(e, "Status")} · substatus {Code(e, "SubStatus")}")));
        }
        catch (System.Xml.XmlException) { observations.Add(new("Recent Windows logon failures", "Security log unreadable")); }
        return observations;
    }

    /// <summary>Forces an immediate Windows clock resync (<c>w32tm /resync /force</c>) through the Agent.</summary>
    public async Task<(bool Ok, string Message)> SyncWindowsClockAsync(CancellationToken ct)
    {
        try
        {
            if (commands is not null)
            {
                if (!commands.HasAdminRights)
                    return (false, "Administrator rights (Agent) are required to synchronize the Windows clock.");
                var res = await commands.RunAdminToolAsync(SystemCommandRunner.SystemTool("w32tm.exe"), ["/resync", "/force"], ct).ConfigureAwait(false);
                if (res is null)
                    return (false, "Couldn't run Windows time sync.");
                if (SystemCommandRunner.AgentFailure(res) is { } agentErr)
                    return (false, agentErr);
                if (res.ExitCode == 0)
                    return (true, "Windows clock synchronized.");
                var detail = !string.IsNullOrWhiteSpace(res.StdErr) ? res.StdErr.Trim() : res.StdOut.Trim();
                return (false, detail.Length > 0 ? detail : $"w32tm exited with code {res.ExitCode}.");
            }

            var local = await launcher.RunAsync(SystemCommandRunner.SystemTool("w32tm.exe"), ["/resync", "/force"], TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (local is { ExitCode: 0, TimedOut: false })
                return (true, "Windows clock synchronized.");
            var localDetail = !string.IsNullOrWhiteSpace(local.StdErr) ? local.StdErr.Trim() : local.StdOut.Trim();
            return (false, localDetail.Length > 0 ? localDetail : "Couldn't synchronize the Windows clock.");
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { return (false, ex.Message); }
    }

    private async Task<string?> ReadAdminOrLocalAsync(string file, IReadOnlyList<string> args, CancellationToken ct)
    {
        if (commands is { HasAdminRights: true })
        {
            try
            {
                var r = await commands.RunAdminToolAsync(file, args, ct).ConfigureAwait(false);
                if (r is { ExitCode: 0, TimedOut: false } && SystemCommandRunner.AgentFailure(r) is null)
                    return r.StdOut;
            }
            catch (OperationCanceledException) { throw; }
            catch { }
        }
        return await ReadAsync(file, args, ct).ConfigureAwait(false);
    }

    private static string Code(WinEvent e, string name) => e.NamedData.TryGetValue(name, out var code) &&
        code.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && uint.TryParse(code.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out _)
        ? code : "Unavailable";

    public static IEnumerable<SupportObservation> ParseJoin(string? output)
    {
        foreach (var (key, label) in new[] { ("AzureAdJoined", "Microsoft Entra join"), ("DomainJoined", "Windows domain join") })
        {
            var value = Field(output, key);
            yield return new(label, value switch { "YES" => "Joined", "NO" => "Not joined", _ => "Unavailable" });
        }
    }

    public static readonly string[] W32tmLeapKeys =
        ["Leap Indicator", "Sprungindikator", "Indicador de salto", "Indicateur de saut", "閏インジケーター", "跃迁指示符"];
    public static readonly string[] W32tmPhaseKeys =
        ["Phase Offset", "Phasenabweichung", "Desfase de fase", "Décalage de phase", "Deslocamento de fase", "位相オフセット", "阶段偏移"];
    public static readonly string[] W32tmSourceKeys =
        ["Source", "Quelle", "Origen", "Origine", "Origem", "ソース", "源"];
    public static readonly string[] W32tmLastSyncKeys =
        ["Last Successful Sync Time", "Letzte erfolgreiche Synchronisierungszeit", "Última hora de sincronización correcta", "Heure de dernière synchronisation réussie", "Última hora de sincronização bem-sucedida", "最終正常同期時刻", "上次成功同步时间"];

    internal static string? FieldAny(string? output, params string[] keys) => (output ?? "").Split('\n', StringSplitOptions.TrimEntries)
        .Select(line => line.Split(':', 2, StringSplitOptions.TrimEntries))
        .FirstOrDefault(pair => pair.Length == 2 && keys.Any(k => string.Equals(pair[0], k, StringComparison.OrdinalIgnoreCase)))?[1];

    public static string DescribeClock(string? output)
    {
        if (FieldAny(output, W32tmLeapKeys) is not { } indicator) return "Synchronization status unavailable";
        if (indicator.StartsWith("3", StringComparison.Ordinal)) return "Windows reports that the clock is not synchronized";
        var offset = FieldAny(output, W32tmPhaseKeys);
        var token = offset?.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.TrimEnd('s', 'S', '秒').Replace(',', '.');
        return token is not null && double.TryParse(token, NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds) && double.IsFinite(seconds)
            ? $"Last reported phase offset: {seconds:+0.000;-0.000;0.000} seconds"
            : "No clock offset reported";
    }

    private static string? Field(string? output, string key) => (output ?? "").Split('\n', StringSplitOptions.TrimEntries)
        .Select(line => line.Split(':', 2, StringSplitOptions.TrimEntries))
        .FirstOrDefault(pair => pair.Length == 2 && pair[0] == key)?[1];

    public async Task<IReadOnlyList<DockDevice>?> ReadDockAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            return await ReadDockWindowsAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return null; }
    }

    [SupportedOSPlatform("windows")]
    private static async Task<IReadOnlyList<DockDevice>> ReadDockWindowsAsync(CancellationToken ct) =>
        await Task.Run(() => Platform.WindowsDockDeviceReader.Read(ct), CancellationToken.None)
            .WaitAsync(TimeSpan.FromSeconds(15), ct)
            .ConfigureAwait(false);

    public static IEnumerable<DockDevice> MissingDevices(IEnumerable<DockDevice> before, IEnumerable<DockDevice> after)
    {
        var present = after.Select(d => d.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return before.Where(d => !present.Contains(d.Id));
    }

    private async Task<string?> ReadAsync(string file, IReadOnlyList<string> args, CancellationToken ct)
    {
        // Do not send unfiltered dsregcmd, Security log or PnP output to the diagnostic logger.
        try
        {
            var result = await launcher.RunAsync(file, args, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            return result is { ExitCode: 0, TimedOut: false } ? result.StdOut : null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return null; }
    }
}
