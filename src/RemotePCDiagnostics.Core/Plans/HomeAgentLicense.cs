using System.Net;
using System.Text;

namespace RemotePCDiagnostics.Core.Plans;

/// <summary>
/// What lets the $9 one-PC plan's Agent work: a license for this PC, signed by the Portal. The Agent installed from the Portal's
/// <c>/buy/home/agent</c> download carries no key and no license. When it starts it reads the license it saved, or asks the Portal for
/// the one bought for this PC (<c>/api/plan-licenses/machine?machine=&lt;MachineGuid&gt;</c>), and until one checks out it does nothing.
/// The license only works on the PC it names, so the Portal hands it to whoever asks with that PC's id.
/// </summary>
public sealed class HomeAgentLicense
{
    public const string FileName = "plan-license.json";

    private readonly string _path;
    private readonly string _portalOrigin;
    private readonly Func<string> _machineId;
    private readonly HttpClient _http;
    private readonly string? _publicKeyPem;
    private readonly Func<DateTimeOffset> _clock;

    /// <param name="path">Where the license is kept: the Agent's state folder, which only Administrators and SYSTEM can change.</param>
    public HomeAgentLicense(string path, string portalOrigin, Func<string> machineId, HttpClient? http = null,
        string? publicKeyPem = PlanLicenses.TrustedPublicKeyPem, Func<DateTimeOffset>? clock = null)
    {
        _path = path;
        _portalOrigin = portalOrigin.TrimEnd('/');
        _machineId = machineId;
        _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        _publicKeyPem = publicKeyPem;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>The usual place: <c>%ProgramData%\RemotePCDiagnostics\state\plan-license.json</c>.</summary>
    public static string DefaultPath() => ProtectedState.PathFor(FileName);

    /// <summary>The saved license, checked for this PC now. Only the one-PC plan counts: it's the only plan whose Agent has no shop.</summary>
    public PlanLicenseCheck CheckSaved() => CheckForHome(ReadSaved());

    /// <summary>
    /// Asks the Portal once for this PC's license, and saves it when it checks out. Returns the check; a Portal that can't be
    /// reached, or has no license for this PC yet, is <see cref="PlanLicenseStatus.Missing"/>.
    /// </summary>
    public async Task<PlanLicenseCheck> TryFetchAsync(CancellationToken cancellationToken = default)
    {
        var machine = SafeMachineId();
        if (!Guid.TryParse(machine, out _)) return new(PlanLicenseStatus.OtherPc, null, null);
        try
        {
            using var response = await _http.GetAsync(
                _portalOrigin + "/api/plan-licenses/machine?machine=" + Uri.EscapeDataString(machine), cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotFound || !response.IsSuccessStatusCode) return new(PlanLicenseStatus.Missing, null, null);
            var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            var check = CheckForHome(json);
            if (check.IsValid) Save(json);
            return check;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or UnauthorizedAccessException)
        {
            if (cancellationToken.IsCancellationRequested) throw;
            return new(PlanLicenseStatus.Missing, null, null);
        }
    }

    /// <summary>
    /// Returns once this PC has a valid license (saved, or fetched from the Portal), asking the Portal again after
    /// <paramref name="firstRetry"/>, then less often up to <paramref name="maxRetry"/>. False only when cancelled.
    /// </summary>
    public async Task<bool> WaitAsync(Action<string>? log, CancellationToken cancellationToken, TimeSpan? firstRetry = null, TimeSpan? maxRetry = null)
    {
        var saved = CheckSaved();
        if (saved.IsValid) return true;
        if (saved.Status != PlanLicenseStatus.Missing)
            log?.Invoke($"[plan] The saved license doesn't unlock this PC ({saved.Status}); asking the Portal again.");
        var delay = firstRetry ?? TimeSpan.FromSeconds(30);
        var max = maxRetry ?? TimeSpan.FromHours(1);
        while (!cancellationToken.IsCancellationRequested)
        {
            PlanLicenseCheck fetched;
            try { fetched = await TryFetchAsync(cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return false; }
            if (fetched.IsValid)
            {
                log?.Invoke($"[plan] License {fetched.License?.LicenseId} for this PC is saved; the Agent is on.");
                return true;
            }
            log?.Invoke($"[plan] No license for this PC from {_portalOrigin} yet ({fetched.Status}). The Agent stays off; asking again in {delay.TotalMinutes:0.#} min.");
            try { await Task.Delay(delay, cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return false; }
            delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, max.Ticks));
        }
        return false;
    }

    private PlanLicenseCheck CheckForHome(string? json)
    {
        var check = PlanLicenses.Check(json, SafeMachineId(), _clock(), _publicKeyPem);
        return check.IsValid && check.Tier != PlanTier.Home ? new(PlanLicenseStatus.UnknownPlan, check.Tier, check.License) : check;
    }

    private string? ReadSaved()
    {
        try { return File.Exists(_path) ? File.ReadAllText(_path, Encoding.UTF8) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private void Save(string json)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var temp = _path + ".tmp";
            File.WriteAllText(temp, json, Encoding.UTF8);
            File.Move(temp, _path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Kept in memory for this run only: the next start asks the Portal again.
        }
    }

    private string SafeMachineId()
    {
        try { return _machineId() ?? ""; }
        catch { return ""; }
    }
}
