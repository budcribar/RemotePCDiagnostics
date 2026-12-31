using Microsoft.JSInterop;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.UI;

/// <summary>
/// Sends the latest benchmark pass and this PC's hardware to the shop's Admin site (the comparison on its Benchmarks page). The
/// Benchmark page's Upload results calls it, and it uploads by itself whenever a pass finishes, so the comparison is never stale.
/// The state (message, link, failed) is shared, so the page shows an automatic upload too.
/// </summary>
public sealed class BenchmarkUploader
{
    private readonly BenchmarkService _bench;
    private readonly AppServices _app;
    private readonly ISessionContext _session;
    private readonly IElevatedCommandBridge? _bridge;
    private readonly ShopRelayClient _fallbackRelay = new();
    private int _uploading;

    public BenchmarkUploader(BenchmarkService bench, AppServices app, ISessionContext session, IElevatedCommandBridge? bridge = null)
    {
        _bench = bench;
        _app = app;
        _session = session;
        _bridge = bridge;
        bench.PassFinished += run =>
        {
            if (run.Measurements.Count > 0 && CanUpload)
                _ = UploadAsync(automatic: true);
        };
    }

    public event Action? Changed;
    public bool Uploading => Volatile.Read(ref _uploading) == 1;
    public bool Failed { get; private set; }
    /// <summary>The last upload got nowhere because the Agent has no shop API key (a PC added by invite has only its own token).</summary>
    public bool NotEnrolled { get; private set; }
    public string? Message { get; private set; }
    public string? CompareUrl { get; private set; }
    /// <summary>Goes up with every finished upload, so an agent can tell a new result from the one it saw before clicking.</summary>
    public int Seq { get; private set; }
    /// <summary>When the last upload finished, and whether it ran by itself after a pass.</summary>
    public DateTimeOffset? LastAt { get; private set; }
    public bool LastAutomatic { get; private set; }

    private string? RelayServerUrl =>
        !string.IsNullOrWhiteSpace(_app.Preferences?.Current.RelayServerUrl) ? _app.Preferences!.Current.RelayServerUrl : _session.ServerUri?.ToString();

    private string ApiKey => _app.Preferences?.Current.ShopApiKey?.Trim() ?? "";

    private bool HasDirectCredentials =>
        ApiKey.StartsWith(ShopRelayClient.ApiKeyPrefix, StringComparison.Ordinal) && ApiKey.Length > ShopRelayClient.ApiKeyPrefix.Length
        && ShopRelayClient.TryParseRelayUri(RelayServerUrl, out _);

    private bool CanUploadViaAgent => _bridge is { IsConnected: true };

    public bool CanUpload => HasDirectCredentials || CanUploadViaAgent;

    public async Task UploadAsync(bool automatic = false)
    {
        var direct = HasDirectCredentials && ShopRelayClient.TryParseRelayUri(RelayServerUrl, out var relayUri) && relayUri is not null;
        if (!direct && !CanUploadViaAgent) return;
        if (Interlocked.CompareExchange(ref _uploading, 1, 0) != 0) return;
        Failed = false;
        NotEnrolled = false;
        Message = automatic ? Localization.UiText.L("BenchUpload.UploadingToShop") : Localization.UiText.L("BenchUpload.ReadingHardware");
        Raise();
        try
        {
            var hardware = _app.Commands is { } commands ? await HardwareIdentityProbe.ReadAsync(commands, CancellationToken.None) : new BenchmarkHardware();
            var request = BenchmarkUpload.Build(BenchmarkUpload.LatestRun(_bench.Before, _bench.After), MachineIdentity.Read(_session.MachineName), _session.MachineName, hardware);
            if (request is null)
            {
                Fail(Localization.UiText.L("BenchUpload.NoResults"));
                return;
            }
            Message = Localization.UiText.L("BenchUpload.Uploading");
            Raise();
            ShopBenchmarkUploadResult? result;
            if (direct)
            {
                ShopRelayClient.TryParseRelayUri(RelayServerUrl, out var directUri);
                result = await (_app.ShopRelay ?? _fallbackRelay).UploadBenchmarkAsync(directUri!, ApiKey, request);
            }
            else
            {
                var payloadJson = System.Text.Json.JsonSerializer.Serialize(request, BrowserUploadJson);
                result = await _bridge!.UploadBenchmarkAsync(payloadJson);
                if (result is null)
                {
                    NotEnrolled = true;
                    if (automatic)
                    {
                        // Agent is connected locally but not enrolled in a shop (or predates UploadBenchmark): stay quiet on auto-upload.
                        Message = null;
                        return;
                    }
                    Fail(Localization.UiText.L("BenchUpload.NotEnrolled"));
                    return;
                }
            }
            switch (result)
            {
                case ShopBenchmarkUploadResult.Uploaded up:
                    CompareUrl = up.CompareUrl;
                    Message = up.Computers is > 1
                        ? automatic
                            ? Localization.UiText.L("BenchUpload.UploadedAutoMany", request.Results.Count, up.Computers)
                            : Localization.UiText.L("BenchUpload.UploadedManualMany", request.Results.Count, up.Computers)
                        : automatic
                            ? Localization.UiText.L("BenchUpload.UploadedAutoSingle", request.Results.Count)
                            : Localization.UiText.L("BenchUpload.UploadedManualSingle", request.Results.Count);
                    break;
                case ShopBenchmarkUploadResult.Unauthorized:
                    Fail(Localization.UiText.L("BenchUpload.ApiKeyRejected"));
                    break;
                case ShopBenchmarkUploadResult.PaymentRequired:
                    Fail(Localization.UiText.L("BenchUpload.SubscriptionInactive"));
                    break;
                case ShopBenchmarkUploadResult.InvalidRequest bad:
                    Fail(Localization.UiText.L("BenchUpload.PortalRejected", bad.Error));
                    break;
                case ShopBenchmarkUploadResult.NetworkError net:
                    Fail(Localization.UiText.L("BenchUpload.CouldNotReach", net.Message));
                    break;
            }
        }
        catch (Exception ex)
        {
            Fail(Localization.UiText.L("BenchUpload.Failed", ex.Message));
        }
        finally
        {
            LastAt = DateTimeOffset.UtcNow;
            LastAutomatic = automatic;
            Seq++;
            Volatile.Write(ref _uploading, 0);
            Raise();
        }
    }

    /// <summary>Upload results on the page: this PC's own way first, and the technician's signed-in Portal session when this PC can't upload itself.</summary>
    public async Task UploadFromPageAsync(IJSRuntime js)
    {
        if (CanUpload)
        {
            await UploadAsync();
            if (!NotEnrolled || Uploading) return;
        }
        await UploadViaBrowserAsync(js);
    }

    /// <summary>
    /// Uploads the latest benchmark pass through the technician's signed-in Portal browser session
    /// (<c>POST /api/shop/benchmarks</c> with same-origin cookie auth), so target PCs do not need a local API key.
    /// </summary>
    public async Task UploadViaBrowserAsync(Microsoft.JSInterop.IJSRuntime js)
    {
        if (Interlocked.CompareExchange(ref _uploading, 1, 0) != 0) return;
        Failed = false;
        NotEnrolled = false;
        Message = Localization.UiText.L("BenchUpload.ReadingHardware");
        Raise();
        try
        {
            var hardware = _app.Commands is { } commands ? await HardwareIdentityProbe.ReadAsync(commands, CancellationToken.None) : new BenchmarkHardware();
            var request = BenchmarkUpload.Build(BenchmarkUpload.LatestRun(_bench.Before, _bench.After), MachineIdentity.Read(_session.MachineName), _session.MachineName, hardware);
            if (request is null)
            {
                Fail(Localization.UiText.L("BenchUpload.NoResults"));
                return;
            }
            Message = Localization.UiText.L("BenchUpload.Uploading");
            Raise();
            var payloadJson = System.Text.Json.JsonSerializer.Serialize(request, BrowserUploadJson);
            var res = await js.InvokeAsync<BrowserBenchmarkUploadResult>("rpdSession.uploadBenchmark", payloadJson);
            if (res.Ok)
            {
                CompareUrl = res.CompareUrl;
                Message = res.Computers > 1
                    ? Localization.UiText.L("BenchUpload.UploadedManualMany", request.Results.Count, res.Computers)
                    : Localization.UiText.L("BenchUpload.UploadedManualSingle", request.Results.Count);
            }
            else if (res.Status == 401)
            {
                Fail(Localization.UiText.L("BenchUpload.SignInRequired"));
            }
            else if (res.Status == 402)
            {
                Fail(Localization.UiText.L("BenchUpload.SubscriptionInactive"));
            }
            else
            {
                Fail(Localization.UiText.L("BenchUpload.CouldNotUpload", res.Error ?? $"HTTP {res.Status}"));
            }
        }
        catch (Exception ex)
        {
            Fail(Localization.UiText.L("BenchUpload.Failed", ex.Message));
        }
        finally
        {
            LastAt = DateTimeOffset.UtcNow;
            LastAutomatic = false;
            Seq++;
            Volatile.Write(ref _uploading, 0);
            Raise();
        }
    }

    private static readonly System.Text.Json.JsonSerializerOptions BrowserUploadJson = new(System.Text.Json.JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    private sealed record BrowserBenchmarkUploadResult(
        bool Ok,
        int Status,
        string? MachineId,
        string? CompareUrl,
        int Computers,
        string? Error);

    private void Fail(string message)
    {
        Failed = true;
        Message = message;
    }

    private void Raise() { try { Changed?.Invoke(); } catch { } }
}
