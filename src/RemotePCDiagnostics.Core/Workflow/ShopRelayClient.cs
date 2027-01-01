using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Workflow;

public sealed record ShopBrandingDto(
    string? Group = null,
    bool Active = true,
    string? ShopName = null,
    string? LogoDataUri = null,
    string? Phone = null,
    string? Email = null,
    string? Website = null,
    string? Address = null,
    string? TechnicianName = null,
    string? WarrantyFooter = null,
    string? VerificationBaseUrl = null,
    /// <summary>The shop's test list and presets (the portal's Test defaults page); null when the shop never saved one.</summary>
    TestPlan.ShopTestPlan? TestPlan = null,
    IReadOnlyList<Areas.BenignEventRule>? BenignEventRules = null);

public abstract record ShopRelayBrandingResult
{
    private ShopRelayBrandingResult() { }

    public sealed record Found(ShopBranding Branding, string GroupSlug, TestPlan.ShopTestPlan? TestPlan = null, IReadOnlyList<Areas.BenignEventRule>? BenignEventRules = null) : ShopRelayBrandingResult;
    public sealed record NotFoundOrInactive(string GroupSlug) : ShopRelayBrandingResult;
    public sealed record NetworkError(string Message) : ShopRelayBrandingResult;
}

public sealed record ShopReportUploadRequest(
    string Id,
    string Kind,
    string Title,
    string Html,
    string? MachineName = null,
    string? ManufacturerModel = null,
    string? SerialNumber = null,
    string? Verdict = null,
    string? VerificationHash = null,
    string? SummaryJson = null);

public sealed record ShopReportCreatedDto(
    string? Id = null,
    string? Url = null,
    string? ShortHash = null);

public abstract record ShopReportPublishResult
{
    private ShopReportPublishResult() { }

    public sealed record Published(string Id, string Url, string ShortHash) : ShopReportPublishResult;
    public sealed record Unauthorized(string Error = "unauthorized") : ShopReportPublishResult;
    public sealed record PaymentRequired(string Error = "payment_required") : ShopReportPublishResult;
    public sealed record InvalidRequest(string Error) : ShopReportPublishResult;
    public sealed record NetworkError(string Message) : ShopReportPublishResult;
}

public sealed record ShopBenchmarkUploadedDto(string? MachineId = null, string? CompareUrl = null, int? Computers = null);

public abstract record ShopBenchmarkUploadResult
{
    private ShopBenchmarkUploadResult() { }

    /// <param name="CompareUrl">The Admin page that ranks the shop's computers.</param>
    /// <param name="Computers">How many of the shop's computers have uploaded results, this one included.</param>
    public sealed record Uploaded(string CompareUrl, int? Computers) : ShopBenchmarkUploadResult;
    public sealed record Unauthorized : ShopBenchmarkUploadResult;
    public sealed record PaymentRequired : ShopBenchmarkUploadResult;
    public sealed record InvalidRequest(string Error) : ShopBenchmarkUploadResult;
    public sealed record NetworkError(string Message) : ShopBenchmarkUploadResult;
}

/// <summary>
/// HTTP client for talking to a <c>RemoteWebViewService</c> shop relay:
/// <list type="bullet">
/// <item><c>GET {relayBase}/api/shops/{group}/branding</c> — anonymous shop identity lookup &amp; active-subscription check.</item>
/// <item><c>POST {relayBase}/api/reports</c> — authenticated (<c>Bearer rpd_live_...</c>) hosted QR certificate &amp; client service report publishing.</item>
/// <item><c>POST {relayBase}/api/benchmarks</c> — authenticated the same way: this PC's latest benchmark results, for the shop's computer comparison.</item>
/// </list>
/// </summary>
public sealed partial class ShopRelayClient(HttpClient? httpClient = null, ILogger? log = null)
{
    public const string ApiKeyPrefix = "rpd_live_";

    /// <summary>What the token starts with that Admin gives each enrolled Agent. It speaks for that one computer only.</summary>
    public const string AgentTokenPrefix = "rpd_agt_";

    /// <summary>Names the computer an Agent token belongs to; Admin looks the token up by it.</summary>
    public const string MachineIdHeader = "X-Rpcd-Machine-Id";

    /// <summary>
    /// What this PC's Agent uploads its results with: the shop API key when it has one, otherwise its own Agent token (a PC enrolled by
    /// invite never gets the shop's key). Null when it isn't enrolled. Only the Agent holds these; the app asks it to upload.
    /// </summary>
    public static string? UploadCredential(string? shopKey, string? agentToken) =>
        shopKey?.Trim() is { } key && key.StartsWith(ApiKeyPrefix, StringComparison.Ordinal) && IsUploadCredential(key) ? key
        : agentToken?.Trim() is { } token && token.StartsWith(AgentTokenPrefix, StringComparison.Ordinal) && IsUploadCredential(token) ? token
        : null;

    /// <summary>A shop API key or an Agent token, by its form.</summary>
    public static bool IsUploadCredential(string? value) =>
        value is not null && new[] { ApiKeyPrefix, AgentTokenPrefix }.Any(p => value.StartsWith(p, StringComparison.Ordinal) && value.Length > p.Length);

    private static void AddUploadCredential(HttpRequestMessage req, string credential, string machineId)
    {
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential);
        if (credential.StartsWith(AgentTokenPrefix, StringComparison.Ordinal)) req.Headers.TryAddWithoutValidation(MachineIdHeader, machineId.Trim());
    }
    public const string KindQaCertificate = "qa_certificate";
    public const string KindServiceReport = "service_report";
    public const string DefaultShopPortalUrl = RemotePCDiagnostics.Agent.Core.RpcdDomains.DefaultPortalOrigin;
    public const string ShopPortalUrlEnvVar = "REMOTEPC_SHOP_PORTAL_URL";

    private static readonly HttpClient SharedHttpClient = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    })
    {
        Timeout = TimeSpan.FromSeconds(15),
    };

    private static readonly JsonSerializerOptions ReadJsonOptions = new(JsonSerializerDefaults.Web);

    private static readonly JsonSerializerOptions WriteJsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly HttpClient _http = httpClient ?? SharedHttpClient;

    private void LogInfo(string message) => log.Info("[shop-relay] " + message);
    private void LogWarn(string message) => log.Warn("[shop-relay] " + message);

    /// <summary>Parses a user-entered relay server URL (prepending <c>https://</c> if omitted) into an absolute HTTP/HTTPS <see cref="Uri"/>.</summary>
    public static bool TryParseRelayUri(string? raw, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var trimmed = raw.Trim();
        if (trimmed.Any(char.IsWhiteSpace)) return false;
        var candidate = trimmed.Contains("://", StringComparison.Ordinal) ? trimmed : "https://" + trimmed;
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var parsed)) return false;
        if (parsed.Scheme != Uri.UriSchemeHttps && parsed.Scheme != Uri.UriSchemeHttp) return false;
        if (string.IsNullOrWhiteSpace(parsed.Host)) return false;
        uri = new UriBuilder(parsed) { Query = "", Fragment = "" }.Uri;
        return true;
    }

    /// <summary>
    /// Whether the shop API key and diagnostics may be sent to <paramref name="endpoint"/>: https, or plain http only to this PC
    /// (loopback, for a local test relay). A custom relay or portal over plain http gets nothing.
    /// </summary>
    public static bool IsSecureEndpoint(Uri endpoint) =>
        endpoint.Scheme == Uri.UriSchemeHttps || (endpoint.Scheme == Uri.UriSchemeHttp && endpoint.IsLoopback);

    public static string BaseUrl(Uri relayServerUri)
    {
        ArgumentNullException.ThrowIfNull(relayServerUri);
        return new UriBuilder(relayServerUri) { Query = "", Fragment = "" }.Uri.AbsoluteUri.TrimEnd('/');
    }

    /// <summary>
    /// Resolves the HTTP base URL for shop branding, report uploads, and <c>/r/{id}</c> verification links:
    /// maps <c>remotepcdiagnostics.com</c> / <c>*.remotepcdiagnostics.com</c> to <c>https://remotepcdiagnostics.com</c>
    /// and legacy <c>peakswc.com</c> / <c>*.peakswc.com</c> to <c>https://mcp.peakswc.com</c> on port 443,
    /// while keeping loopback and custom hosts all-in-one.
    /// </summary>
    public static string ShopApiBaseUrl(Uri relayServerUri, string? envOverride = null)
    {
        ArgumentNullException.ThrowIfNull(relayServerUri);
        var overrideRaw = envOverride ?? Environment.GetEnvironmentVariable(ShopPortalUrlEnvVar);
        if (!string.IsNullOrWhiteSpace(overrideRaw) && TryParseRelayUri(overrideRaw, out var overrideUri) && overrideUri is not null)
            return BaseUrl(overrideUri);

        if (RemotePCDiagnostics.Agent.Core.RpcdDomains.ResolveKnownPortalOrigin(relayServerUri.Host) is { } portalOrigin)
            return portalOrigin;

        return BaseUrl(relayServerUri);
    }

    /// <summary>Fetches live shop branding and active status from <c>GET {shopApiBase}/api/shops/{group}/branding</c>.</summary>
    public async Task<ShopRelayBrandingResult> FetchBrandingAsync(Uri relayServerUri, string groupSlug, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(relayServerUri);
        var normalizedGroup = SessionLaunchOptions.NormalizeGroup(groupSlug);
        if (string.IsNullOrEmpty(normalizedGroup))
            return new ShopRelayBrandingResult.NetworkError("Enter a shop code first.");

        var relayBase = ShopApiBaseUrl(relayServerUri);
        var requestUri = new Uri($"{relayBase}/api/shops/{Uri.EscapeDataString(normalizedGroup)}/branding", UriKind.Absolute);

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, requestUri);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                LogInfo($"Shop group '{normalizedGroup}' not found or inactive on {relayBase}");
                return new ShopRelayBrandingResult.NotFoundOrInactive(normalizedGroup);
            }

            if (!resp.IsSuccessStatusCode)
            {
                var statusMsg = $"Relay returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).";
                LogWarn($"FetchBrandingAsync failed for '{normalizedGroup}': {statusMsg}");
                return new ShopRelayBrandingResult.NetworkError(statusMsg);
            }

            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var dto = JsonSerializer.Deserialize<ShopBrandingDto>(json, ReadJsonOptions);
            if (dto is null || !dto.Active)
                return new ShopRelayBrandingResult.NotFoundOrInactive(normalizedGroup);

            var verificationBase = !string.IsNullOrWhiteSpace(dto.VerificationBaseUrl)
                ? dto.VerificationBaseUrl.Trim()
                : $"{relayBase}/r";

            var branding = new ShopBranding
            {
                ShopName = dto.ShopName,
                LogoDataUri = dto.LogoDataUri,
                Phone = dto.Phone,
                Email = dto.Email,
                Website = dto.Website,
                Address = dto.Address,
                TechnicianName = dto.TechnicianName,
                WarrantyFooter = dto.WarrantyFooter,
                VerificationBaseUrl = verificationBase,
            }.Normalized();

            var resolvedGroup = SessionLaunchOptions.NormalizeGroup(dto.Group) ?? normalizedGroup;
            var testPlan = dto.TestPlan?.Normalized();
            LogInfo($"Verified active shop '{branding.ShopName ?? resolvedGroup}' (group={resolvedGroup}) on {relayBase}");
            return new ShopRelayBrandingResult.Found(branding, resolvedGroup, testPlan, dto.BenignEventRules);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or InvalidOperationException)
        {
            var msg = ex is TaskCanceledException
                ? $"Timed out connecting to {relayBase}."
                : ex.Message;
            LogWarn($"FetchBrandingAsync error for '{normalizedGroup}' on {relayBase}: {msg}");
            return new ShopRelayBrandingResult.NetworkError(msg);
        }
    }

    /// <summary>Uploads a self-contained HTML certificate or service report to <c>POST {relayBase}/api/reports</c> using <c>Bearer rpd_live_...</c> or an Agent token (<c>Bearer rpd_agt_...</c>).</summary>
    public Task<ShopReportPublishResult> PublishReportAsync(
        Uri relayServerUri,
        string apiKey,
        ShopReportUploadRequest request,
        CancellationToken ct = default) =>
        PublishReportAsync(relayServerUri, apiKey, request, machineId: null, ct);

    /// <summary>Uploads a self-contained HTML certificate or service report to <c>POST {relayBase}/api/reports</c> using a shop API key or this PC's Agent token.</summary>
    public async Task<ShopReportPublishResult> PublishReportAsync(
        Uri relayServerUri,
        string apiKey,
        ShopReportUploadRequest request,
        string? machineId,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(relayServerUri);
        ArgumentNullException.ThrowIfNull(request);

        var trimmedKey = apiKey?.Trim() ?? "";
        if (!IsUploadCredential(trimmedKey))
            return new ShopReportPublishResult.InvalidRequest("A shop API key (rpd_live_...) or this PC's Agent sign-in is needed to publish.");

        if (string.IsNullOrWhiteSpace(request.Id) || !ReportIdRegex().IsMatch(request.Id))
            return new ShopReportPublishResult.InvalidRequest("invalid_id");

        if (!string.Equals(request.Kind, KindQaCertificate, StringComparison.Ordinal)
            && !string.Equals(request.Kind, KindServiceReport, StringComparison.Ordinal)
            && !string.Equals(request.Kind, KindIntakeReport, StringComparison.Ordinal))
            return new ShopReportPublishResult.InvalidRequest("invalid_kind");

        if (string.IsNullOrWhiteSpace(request.Html))
            return new ShopReportPublishResult.InvalidRequest("empty_html");

        var relayBase = ShopApiBaseUrl(relayServerUri);
        var endpoint = new Uri($"{relayBase}/api/reports", UriKind.Absolute);
        if (!IsSecureEndpoint(endpoint))
            return new ShopReportPublishResult.InvalidRequest("insecure_url");

        try
        {
            var payload = JsonSerializer.Serialize(request, WriteJsonOptions);
            using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json"),
            };
            AddUploadCredential(req, trimmedKey, machineId ?? request.MachineName ?? "");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

            if (resp.StatusCode is HttpStatusCode.Created or HttpStatusCode.OK)
            {
                var created = string.IsNullOrWhiteSpace(body)
                    ? null
                    : JsonSerializer.Deserialize<ShopReportCreatedDto>(body, ReadJsonOptions);
                var id = !string.IsNullOrWhiteSpace(created?.Id) ? created.Id! : request.Id;
                var rawUrl = !string.IsNullOrWhiteSpace(created?.Url)
                    ? created.Url!
                    : $"{relayBase}/r/{Uri.EscapeDataString(id)}";
                var resolvedUrl = rawUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                    || rawUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                    ? rawUrl
                    : $"{relayBase}/{rawUrl.TrimStart('/')}";
                var shortHash = created?.ShortHash ?? (request.VerificationHash is { Length: >= 12 } vh ? vh[..12].ToLowerInvariant() : "");
                LogInfo($"Published hosted {request.Kind} id={id} url={resolvedUrl}");
                return new ShopReportPublishResult.Published(id, resolvedUrl, shortHash);
            }

            var serverError = TryReadErrorCode(body);
            if (resp.StatusCode == HttpStatusCode.Unauthorized)
                return new ShopReportPublishResult.Unauthorized(serverError ?? "unauthorized");

            if (resp.StatusCode == HttpStatusCode.PaymentRequired)
                return new ShopReportPublishResult.PaymentRequired(serverError ?? "payment_required");

            if ((int)resp.StatusCode is >= 400 and < 500)
                return new ShopReportPublishResult.InvalidRequest(serverError ?? $"HTTP {(int)resp.StatusCode}");

            var msg = $"Relay returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).";
            LogWarn($"PublishReportAsync failed for '{request.Id}': {msg}");
            return new ShopReportPublishResult.NetworkError(msg);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or InvalidOperationException)
        {
            var msg = ex is TaskCanceledException
                ? Localization.CoreText.L("Core.Workflow.RelayReportTimeout", relayBase)
                : ex.Message;
            LogWarn($"PublishReportAsync error for '{request.Id}' on {relayBase}: {msg}");
            return new ShopReportPublishResult.NetworkError(msg);
        }
    }

    private sealed record HardwareUploadBody(string MachineId, string MachineName, Benchmarks.BenchmarkHardware Hardware);

    /// <summary>
    /// Uploads this PC's hardware specification snapshot to <c>POST {shopApiBase}/api/hardware</c> with the shop's
    /// <c>Bearer rpd_live_...</c> key or the Agent's own token (called by the Agent on first connect and whenever hardware changes).
    /// </summary>
    public async Task<bool> UploadHardwareAsync(Uri relayServerUri, string apiKey, string machineId, string machineName,
        Benchmarks.BenchmarkHardware hardware, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(relayServerUri);
        ArgumentNullException.ThrowIfNull(hardware);
        var trimmedKey = apiKey?.Trim() ?? "";
        if (!IsUploadCredential(trimmedKey))
            return false;
        if (string.IsNullOrWhiteSpace(machineId))
            return false;

        var shopBase = ShopApiBaseUrl(relayServerUri);
        var endpoint = new Uri($"{shopBase}/api/hardware", UriKind.Absolute);
        if (!IsSecureEndpoint(endpoint))
            return false;
        try
        {
            var payload = new HardwareUploadBody(machineId.Trim(), string.IsNullOrWhiteSpace(machineName) ? machineId.Trim() : machineName.Trim(), hardware);
            using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
            {
                Content = new StringContent(JsonSerializer.Serialize(payload, WriteJsonOptions), Encoding.UTF8, "application/json"),
            };
            AddUploadCredential(req, trimmedKey, machineId);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (resp.StatusCode is HttpStatusCode.OK or HttpStatusCode.Created)
            {
                LogInfo($"Uploaded hardware snapshot for {machineId} to {shopBase}");
                return true;
            }
            LogWarn($"UploadHardwareAsync returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).");
            return false;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogWarn("UploadHardwareAsync failed: " + ex.Message);
            return false;
        }
    }

    /// <summary>
    /// Uploads this PC's benchmark results and hardware to <c>POST {shopApiBase}/api/benchmarks</c> with the shop's <c>Bearer rpd_live_...</c>
    /// key, or the Agent's own token (<see cref="UploadCredential"/>). Admin keeps the latest upload per computer and ranks the shop's computers.
    /// </summary>
    public async Task<ShopBenchmarkUploadResult> UploadBenchmarkAsync(Uri relayServerUri, string apiKey, Benchmarks.BenchmarkUploadRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(relayServerUri);
        ArgumentNullException.ThrowIfNull(request);
        var trimmedKey = apiKey?.Trim() ?? "";
        if (!IsUploadCredential(trimmedKey))
            return new ShopBenchmarkUploadResult.InvalidRequest(Localization.CoreText.L("Core.Workflow.RelayBenchNeedsKey"));
        if (request.Results.Count == 0)
            return new ShopBenchmarkUploadResult.InvalidRequest("no_results");

        var shopBase = ShopApiBaseUrl(relayServerUri);
        var endpoint = new Uri($"{shopBase}/api/benchmarks", UriKind.Absolute);
        if (!IsSecureEndpoint(endpoint))
            return new ShopBenchmarkUploadResult.InvalidRequest("insecure_url");
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
            {
                Content = new StringContent(JsonSerializer.Serialize(request, WriteJsonOptions), Encoding.UTF8, "application/json"),
            };
            AddUploadCredential(req, trimmedKey, request.MachineId);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (resp.StatusCode is HttpStatusCode.Created or HttpStatusCode.OK)
            {
                var dto = string.IsNullOrWhiteSpace(body) ? null : JsonSerializer.Deserialize<ShopBenchmarkUploadedDto>(body, ReadJsonOptions);
                var url = dto?.CompareUrl is { Length: > 0 } u && (u.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || u.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                    ? u
                    : $"{shopBase}/benchmarks";
                LogInfo($"Uploaded benchmark results ({request.Results.Count} tests) to {shopBase}");
                return new ShopBenchmarkUploadResult.Uploaded(url, dto?.Computers);
            }
            var serverError = TryReadErrorCode(body);
            if (resp.StatusCode == HttpStatusCode.Unauthorized)
                return new ShopBenchmarkUploadResult.Unauthorized();
            if (resp.StatusCode == HttpStatusCode.PaymentRequired)
                return new ShopBenchmarkUploadResult.PaymentRequired();
            if ((int)resp.StatusCode is >= 400 and < 500)
                return new ShopBenchmarkUploadResult.InvalidRequest(serverError ?? $"HTTP {(int)resp.StatusCode}");
            var msg = $"Portal returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).";
            LogWarn("UploadBenchmarkAsync failed: " + msg);
            return new ShopBenchmarkUploadResult.NetworkError(msg);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or InvalidOperationException)
        {
            var msg = ex is TaskCanceledException ? Localization.CoreText.L("Core.Workflow.RelayBenchTimeout", shopBase) : ex.Message;
            LogWarn($"UploadBenchmarkAsync error on {shopBase}: {msg}");
            return new ShopBenchmarkUploadResult.NetworkError(msg);
        }
    }

    public static string ComputeSha256Hex(string content) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(content ?? "")));

    public static string BuildServiceReportId(DateTimeOffset generated, string sha256Hex)
    {
        var suffix = !string.IsNullOrWhiteSpace(sha256Hex) && sha256Hex.Length >= 6
            ? sha256Hex[..6].ToUpperInvariant()
            : "000000";
        return $"SR-{generated.UtcDateTime:yyyyMMdd}-{suffix}";
    }

    public const string KindIntakeReport = "intake_report";

    public static string BuildIntakeReportId(DateTimeOffset generated, string sha256Hex)
    {
        var suffix = !string.IsNullOrWhiteSpace(sha256Hex) && sha256Hex.Length >= 6
            ? sha256Hex[..6].ToUpperInvariant()
            : "000000";
        return $"IR-{generated.UtcDateTime:yyyyMMdd}-{suffix}";
    }

    public static ShopReportUploadRequest CreateIntakeReportRequest(
        string machineName,
        string html,
        string verdict,
        DateTimeOffset? generated = null,
        string? manufacturerModel = null,
        string? serialNumber = null)
    {
        var when = generated ?? DateTimeOffset.UtcNow;
        var hash = ComputeSha256Hex(html);
        return IntakeReportRequest(BuildIntakeReportId(when, hash), hash, machineName, html, verdict, manufacturerModel, serialNumber);
    }

    private static ShopReportUploadRequest IntakeReportRequest(
        string id, string hash, string machineName, string html, string verdict, string? manufacturerModel, string? serialNumber)
    {
        var resolvedMachine = string.IsNullOrWhiteSpace(machineName) ? Localization.OsTerminology.Adapt("Windows PC") : machineName.Trim();
        var model = string.IsNullOrWhiteSpace(manufacturerModel) ? null : manufacturerModel.Trim();
        var serial = string.IsNullOrWhiteSpace(serialNumber) ? null : serialNumber.Trim();
        return new ShopReportUploadRequest(
            Id: id,
            Kind: KindIntakeReport,
            Title: $"PC Intake & Diagnostic Report — {resolvedMachine}",
            Html: html,
            MachineName: resolvedMachine,
            ManufacturerModel: model,
            SerialNumber: serial,
            Verdict: string.IsNullOrWhiteSpace(verdict) ? "INTAKE" : verdict.Trim(),
            VerificationHash: hash);
    }

    /// <summary>The intake report exactly as it was saved, under the id and code printed on it.</summary>
    public static ShopReportUploadRequest CreateIntakeReportRequest(SavedQaCertificate saved)
    {
        ArgumentNullException.ThrowIfNull(saved);
        return IntakeReportRequest(saved.CertificateId, saved.VerificationHash, saved.MachineName, saved.Html, saved.Verdict switch
        {
            HardwareQaVerdict.CertifiedPass => "PASS",
            HardwareQaVerdict.PassedWithNotes => "WARN",
            HardwareQaVerdict.AttentionRequired => "ATTENTION",
            _ => "INTAKE",
        }, Reported(saved.ManufacturerModel), Reported(saved.SerialNumber));
    }

    /// <summary>The certificate exactly as it was saved, under the id and code printed on it.</summary>
    public static ShopReportUploadRequest CreateQaCertificateRequest(SavedQaCertificate saved)
    {
        ArgumentNullException.ThrowIfNull(saved);
        return QaCertificateRequest(saved.CertificateId, saved.VerificationHash, saved.MachineName, saved.ManufacturerModel, saved.SerialNumber, saved.Verdict, saved.Html);
    }

    public static ShopReportUploadRequest CreateQaCertificateRequest(HardwareQaSnapshot snapshot, string html)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return QaCertificateRequest(snapshot.CertificateId, snapshot.VerificationHash, snapshot.MachineName, snapshot.ManufacturerModel, snapshot.SerialNumber, snapshot.Verdict, html);
    }

    private static string? Reported(string value) =>
        string.IsNullOrWhiteSpace(value) || string.Equals(value, "Not reported", StringComparison.OrdinalIgnoreCase) ? null : value;

    private static ShopReportUploadRequest QaCertificateRequest(
        string id, string hash, string machineName, string manufacturerModel, string serialNumber, HardwareQaVerdict qaVerdict, string html)
    {
        var model = Reported(manufacturerModel);
        var verdict = qaVerdict switch
        {
            HardwareQaVerdict.CertifiedPass => "PASS",
            HardwareQaVerdict.PassedWithNotes => "PASS_NOTES",
            HardwareQaVerdict.AttentionRequired => "ATTENTION",
            _ => "INTAKE",
        };
        var subject = model ?? machineName;
        return new ShopReportUploadRequest(
            Id: id,
            Kind: KindQaCertificate,
            Title: $"Hardware QA Certificate — {subject}",
            Html: html,
            MachineName: machineName,
            ManufacturerModel: model,
            SerialNumber: Reported(serialNumber),
            Verdict: verdict,
            VerificationHash: hash);
    }

    public static ShopReportUploadRequest CreateServiceReportRequest(
        string machineName,
        string html,
        DateTimeOffset? generated = null,
        string? manufacturerModel = null,
        string? serialNumber = null)
    {
        var when = generated ?? DateTimeOffset.UtcNow;
        var hash = ComputeSha256Hex(html);
        var id = BuildServiceReportId(when, hash);
        var resolvedMachine = string.IsNullOrWhiteSpace(machineName) ? Localization.OsTerminology.Adapt("Windows PC") : machineName.Trim();
        var model = string.IsNullOrWhiteSpace(manufacturerModel) ? null : manufacturerModel.Trim();
        var serial = string.IsNullOrWhiteSpace(serialNumber) ? null : serialNumber.Trim();
        return new ShopReportUploadRequest(
            Id: id,
            Kind: KindServiceReport,
            Title: $"PC Service Report — {resolvedMachine}",
            Html: html,
            MachineName: resolvedMachine,
            ManufacturerModel: model,
            SerialNumber: serial,
            Verdict: "COMPLETED",
            VerificationHash: hash);
    }

    private static string? TryReadErrorCode(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var errProp)
                && errProp.ValueKind == JsonValueKind.String)
                return errProp.GetString();
        }
        catch (JsonException) { }
        return null;
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_-]{2,79}$", RegexOptions.CultureInvariant)]
    private static partial Regex ReportIdRegex();
}
