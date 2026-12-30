using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace RemotePCDiagnostics.Core.Areas;

public enum ClockProbeStatus { Ok, CertificateTimeInvalid, NetworkOrTlsError }

/// <summary>One bracketed HTTPS HEAD/GET response used for clock comparison.</summary>
public sealed record ClockHttpsSample(
    ClockProbeStatus Status,
    DateTimeOffset BeforeUtc,
    DateTimeOffset AfterUtc,
    DateTimeOffset? ServerDateUtc,
    TimeSpan? AgeHeader = null,
    string? Error = null)
{
    public TimeSpan Rtt => AfterUtc - BeforeUtc;
    public DateTimeOffset LocalMidpointUtc => BeforeUtc + TimeSpan.FromTicks(Rtt.Ticks / 2);
    public TimeSpan? Offset => ServerDateUtc is { } srv ? LocalMidpointUtc - srv : null;
}

public interface IClockHttpsProber
{
    Task<ClockHttpsSample> ProbeOnceAsync(Uri uri, CancellationToken ct);
}

/// <summary>
/// Probes the Admin server over HTTPS with full TLS certificate validation enabled.
/// Never bypasses certificate validation: the callback only observes <see cref="X509ChainStatusFlags.NotTimeValid"/> and returns <c>false</c> on any TLS error.
/// </summary>
public sealed class StrictHttpsClockProber(Func<DateTimeOffset>? utcNow = null) : IClockHttpsProber
{
    private readonly Func<DateTimeOffset> _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(4);

    public async Task<ClockHttpsSample> ProbeOnceAsync(Uri uri, CancellationToken ct)
    {
        var sawNotTimeValid = false;
        using var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseDefaultCredentials = false,
            ServerCertificateCustomValidationCallback = (_, _, chain, errors) =>
            {
                if (errors == SslPolicyErrors.None) return true;
                if (chain?.ChainStatus.Any(s => s.Status == X509ChainStatusFlags.NotTimeValid) == true)
                    sawNotTimeValid = true;
                return false;
            },
        };
        using var http = new HttpClient(handler) { Timeout = RequestTimeout };
        using var req = new HttpRequestMessage(HttpMethod.Head, uri);
        req.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true, NoStore = true };

        var before = _utcNow();
        try
        {
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var after = _utcNow();
            return new ClockHttpsSample(ClockProbeStatus.Ok, before, after, resp.Headers.Date, resp.Headers.Age);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) when (sawNotTimeValid || IsNotTimeValidException(ex))
        {
            var after = _utcNow();
            return new ClockHttpsSample(ClockProbeStatus.CertificateTimeInvalid, before, after, null, Error: ex.Message);
        }
        catch (Exception ex)
        {
            var after = _utcNow();
            return new ClockHttpsSample(ClockProbeStatus.NetworkOrTlsError, before, after, null, Error: ex.Message);
        }
    }

    internal static bool IsNotTimeValidException(Exception ex)
    {
        for (var cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is AuthenticationException && cur.Message.Contains("NotTimeValid", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}

/// <summary>How far this PC's clock is from an HTTPS server's, from two responses that agree.</summary>
public static class HttpsClock
{
    public const double OffsetWarningSeconds = 60.0;
    public const double MaxSampleDisagreementSeconds = 15.0;
    public static readonly TimeSpan MaxAcceptableRtt = TimeSpan.FromMilliseconds(2500);
    public static readonly TimeSpan MaxAcceptableAgeHeader = TimeSpan.FromSeconds(5);

    /// <summary>The average offset in seconds (positive: this PC is ahead), and whether both samples are over the warning limit in the
    /// same direction. Null when a sample is unusable or the two disagree.</summary>
    public static (double Seconds, bool OverLimit)? CorroboratedOffset(ClockHttpsSample? s1, ClockHttpsSample? s2)
    {
        if (!IsUsable(s1) || !IsUsable(s2)) return null;
        var o1 = s1!.Offset!.Value.TotalSeconds;
        var o2 = s2!.Offset!.Value.TotalSeconds;
        if (Math.Abs(o1 - o2) > MaxSampleDisagreementSeconds) return null;
        return ((o1 + o2) / 2.0, Math.Abs(o1) > OffsetWarningSeconds && Math.Abs(o2) > OffsetWarningSeconds && Math.Sign(o1) == Math.Sign(o2));
    }

    /// <summary>Asks the server twice. Null when the clock couldn't be compared (offline, a TLS error, a slow answer).</summary>
    public static async Task<(double Seconds, bool OverLimit)?> CompareAsync(IClockHttpsProber prober, Uri uri, CancellationToken ct)
    {
        var first = await prober.ProbeOnceAsync(uri, ct).ConfigureAwait(false);
        if (!IsUsable(first)) return null;
        return CorroboratedOffset(first, await prober.ProbeOnceAsync(uri, ct).ConfigureAwait(false));
    }

    private static bool IsUsable(ClockHttpsSample? s) =>
        s is { Status: ClockProbeStatus.Ok, ServerDateUtc: not null }
        && s.Rtt >= TimeSpan.Zero
        && s.Rtt <= MaxAcceptableRtt
        && (s.AgeHeader is null || s.AgeHeader.Value <= MaxAcceptableAgeHeader);
}
