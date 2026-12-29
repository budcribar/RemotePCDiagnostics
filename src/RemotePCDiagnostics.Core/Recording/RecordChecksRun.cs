using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.Core.Recording;

/// <summary>Where "record the checks" is.</summary>
public enum RecordChecksState { Idle, Recording, Uploading, Uploaded, Failed }

/// <summary>
/// "Record the checks", the one command Admin sends (its Record the checks button and the <c>record_checks</c> tool): turns the recorder on,
/// runs the checks Run all runs (no stress or interactive tests, no fixes), turns it off, and uploads the scrubbed recording, with the results
/// the checks showed, to the one-time upload link Admin gave. Nothing on the PC changes. The checks run as when someone presses Run all, so
/// the person at the PC sees them run.
/// </summary>
public sealed class RecordChecksRun
{
    private readonly ChecksRecording? _recording;
    private readonly ChecksScreenState _screen;
    private readonly ResultStore _store;
    private readonly Func<HttpClient> _http;
    private readonly string _root;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private int _running;

    /// <param name="recording">The app's recorder; null where nothing can be recorded (a simulated PC, or a replay).</param>
    /// <param name="root">Where the recording is saved before it is uploaded (deleted once Admin has it).</param>
    public RecordChecksRun(ChecksRecording? recording, ChecksScreenState screen, ResultStore store, Func<HttpClient>? http = null,
        string? root = null, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _recording = recording;
        _screen = screen;
        _store = store;
        _http = http ?? (() => SharedHttp);
        _root = root ?? Path.Combine(Path.GetTempPath(), "RemotePCDiagnostics", "recordings");
        _delay = delay ?? Task.Delay;
    }

    private static readonly HttpClient SharedHttp = new() { Timeout = TimeSpan.FromMinutes(2) };

    /// <summary>How long to wait before each retry of a failed upload.</summary>
    public static readonly IReadOnlyList<TimeSpan> RetryDelays = [TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(60)];

    /// <summary>The largest recording sent (zipped). A Run all recording is about 0.5 MB.</summary>
    public const long MaxUploadBytes = 25L * 1024 * 1024;

    public event Action? Changed;

    public RecordChecksState State { get; private set; }
    /// <summary>What happened, in plain words (the reason when it failed).</summary>
    public string? Message { get; private set; }
    /// <summary>Goes up with every finished recording, so an agent can tell a new outcome from the one it saw before.</summary>
    public int Seq { get; private set; }
    /// <summary>Admin's id for the uploaded recording.</summary>
    public string? RecordingId { get; private set; }

    public bool IsRunning => Volatile.Read(ref _running) == 1;

    /// <summary>True when this PC has a recorder (false on a simulated PC or in a replay).</summary>
    public bool IsAvailable => _recording is not null;

    /// <summary>Why a recording can't start now, or null when it can.</summary>
    public string? CannotStart()
    {
        if (_recording is null) return CoreText.L("RecordChecks.NotHere");
        if (IsRunning) return CoreText.L("RecordChecks.AlreadyRunning");
        if (_screen.IsBusy) return CoreText.L("RecordChecks.Busy");
        return null;
    }

    /// <summary>Whether <paramref name="link"/> is an upload link this app sends to: an absolute https URL (http only to this PC, for tests).</summary>
    public static bool IsUploadLink(string? link) =>
        Uri.TryCreate(link?.Trim(), UriKind.Absolute, out var uri) && uri.UserInfo.Length == 0
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback));

    /// <summary>
    /// Records the checks and uploads to <paramref name="uploadLink"/>. Returns false (with <see cref="Message"/>) when it can't start; the
    /// outcome of a started recording is in <see cref="State"/> once the returned run finishes.
    /// </summary>
    public bool TryStart(string? uploadLink, out Task run)
    {
        run = Task.CompletedTask;
        if (!IsUploadLink(uploadLink)) { Finish(RecordChecksState.Failed, CoreText.L("RecordChecks.BadLink")); return false; }
        if (CannotStart() is { } why) { Finish(RecordChecksState.Failed, why); return false; }
        if (Interlocked.CompareExchange(ref _running, 1, 0) != 0) { Finish(RecordChecksState.Failed, CoreText.L("RecordChecks.AlreadyRunning")); return false; }
        run = RunAsync(new Uri(uploadLink!.Trim()));
        return true;
    }

    private async Task RunAsync(Uri link)
    {
        string? folder = null;
        try
        {
            RecordingId = null;
            Set(RecordChecksState.Recording, CoreText.L("RecordChecks.Running"));
            if (!_recording!.Start()) { Finish(RecordChecksState.Failed, CoreText.L("RecordChecks.AlreadyRunning")); return; }
            if (!_screen.TryStartGroup(CheckGroup.Checks, out var checks, allModules: true))
            {
                // Another run came first: its results aren't this recording's.
                _recording.Cancel();
                Finish(RecordChecksState.Failed, CoreText.L("RecordChecks.AlreadyRunning"));
                return;
            }
            try { await checks.ConfigureAwait(false); }
            catch { _recording.Cancel(); throw; }
            var results = _screen.ChecksModules.Select(m => _store.Get(m.Name))
                .Where(r => r is not null && r.Status is not (DiagnosticStatus.NotRun or DiagnosticStatus.Running)).Cast<DiagnosticResult>().ToList();
            if (results.Count == 0 || results.All(r => r.Cancelled))
            {
                _recording.Cancel();
                Finish(RecordChecksState.Failed, CoreText.L("RecordChecks.Stopped"));
                return;
            }
            folder = await Task.Run(() => _recording.Stop(_root, results)).ConfigureAwait(false);
            var zip = ChecksRecording.Zip(folder);
            if (zip.LongLength > MaxUploadBytes) { Finish(RecordChecksState.Failed, CoreText.L("RecordChecks.TooBig", zip.LongLength / (1024 * 1024))); return; }
            Set(RecordChecksState.Uploading, CoreText.L("RecordChecks.Uploading"));
            var (ok, id, problem) = await UploadAsync(link, zip, Path.GetFileName(folder)).ConfigureAwait(false);
            if (ok)
            {
                RecordingId = id;
                Finish(RecordChecksState.Uploaded, CoreText.L("RecordChecks.Uploaded", results.Count));
                try { Directory.Delete(folder, recursive: true); } catch { /* the temp copy goes when Windows cleans temp */ }
            }
            else Finish(RecordChecksState.Failed, problem ?? CoreText.L("RecordChecks.UploadFailed", ""));
        }
        catch (Exception ex)
        {
            if (_recording is { IsRecording: true }) _recording.Cancel();
            Finish(RecordChecksState.Failed, CoreText.L("RecordChecks.Failed", ex.Message));
        }
        finally
        {
            Volatile.Write(ref _running, 0);
        }
    }

    /// <summary>Sends the zip; a network error or a server error is retried (<see cref="RetryDelays"/>), a refusal is not.</summary>
    private async Task<(bool Ok, string? Id, string? Problem)> UploadAsync(Uri link, byte[] zip, string name)
    {
        string? last = null;
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var content = new ByteArrayContent(zip);
                content.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
                using var request = new HttpRequestMessage(HttpMethod.Post, link) { Content = content };
                request.Headers.Add("X-Recording-Name", name);
                using var response = await _http().SendAsync(request).ConfigureAwait(false);
                if (response.IsSuccessStatusCode) return (true, await ReadIdAsync(response).ConfigureAwait(false), null);
                // The link was used, expired or isn't this PC's: Admin has to give a new one.
                if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.Gone)
                    return (false, null, CoreText.L("RecordChecks.LinkRefused"));
                if ((int)response.StatusCode is >= 400 and < 500)
                    return (false, null, CoreText.L("RecordChecks.UploadFailed", $"HTTP {(int)response.StatusCode}"));
                last = $"HTTP {(int)response.StatusCode}";
            }
            catch (HttpRequestException ex) { last = ex.Message; }
            catch (TaskCanceledException) { last = CoreText.L("RecordChecks.TimedOut"); }
            if (attempt >= RetryDelays.Count) return (false, null, CoreText.L("RecordChecks.UploadFailed", last ?? ""));
            Set(RecordChecksState.Uploading, CoreText.L("RecordChecks.Retrying", last ?? ""));
            await _delay(RetryDelays[attempt], CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static async Task<string?> ReadIdAsync(HttpResponseMessage response)
    {
        try
        {
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync().ConfigureAwait(false));
            return doc.RootElement.TryGetProperty("recordingId", out var id) && id.ValueKind == JsonValueKind.String ? id.GetString() : null;
        }
        catch (JsonException) { return null; }
    }

    private void Set(RecordChecksState state, string message)
    {
        State = state;
        Message = message;
        Raise();
    }

    private void Finish(RecordChecksState state, string message)
    {
        State = state;
        Message = message;
        Seq++;
        Raise();
    }

    private void Raise() { try { Changed?.Invoke(); } catch { } }
}
