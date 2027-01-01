using Microsoft.AspNetCore.Components;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Webcam;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

public sealed class WebcamInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    public static readonly TimeSpan[] DurationChoices = [TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10)];

    public override string Id => "webcam";
    public override string Slug => ModuleSlugs.Webcam;
    public override string Icon => "cam";
    public override Type Pane => typeof(WebcamPane);

    public IReadOnlyList<WebcamDevice> Cameras { get; private set; } = [];
    public string? CameraId { get; private set; }
    public TimeSpan Duration { get; private set; } = TimeSpan.FromSeconds(5);

    private IWebcamTestModule? Module => Page.Module<IWebcamTestModule>(Slug);

    /// <summary>
    /// The result the pane shows: the module's own when it holds a report (a person's verdict, or a run without instances), else the
    /// selected camera's result (each camera runs as its own instance, so the module's result only lists them).
    /// </summary>
    public DiagnosticResult Shown
    {
        get
        {
            var module = Result;
            if (module.Status == DiagnosticStatus.Running || module.Payload is not InstanceResults all) return module;
            var key = CameraId is { } id ? InstanceKeys.From(id) : null;
            return (key is null ? null : Store.GetInstance(Slug, key)) ?? all.Results.LastOrDefault() ?? module;
        }
    }

    public override bool Running => Shown.Status == DiagnosticStatus.Running;
    public override bool HasResult => Shown.Status != DiagnosticStatus.NotRun;
    /// <summary>The whole test, every camera, like the dashboard; the pane shows the selected camera.</summary>
    public override InteractiveTestStatus Status => Running
        ? FromResult("") with { Summary = L("Interactive.Webcam.SummaryRunning") }
        : FromResult(L("Interactive.Webcam.SummaryDefault"));

    /// <summary>The cameras not shown whose last result isn't a pass, so the page doesn't say Pass while the dashboard says Failed.</summary>
    public string OthersWithProblems => Result.Payload is InstanceResults all
        ? string.Join(", ", all.Results
            .Where(r => r.InstanceKey != Shown.InstanceKey && r.Status is (DiagnosticStatus.Warning or DiagnosticStatus.Error)).Select(r => r.InstanceLabel))
        : "";

    /// <summary>"Do you see yourself?" With no camera picture on the PC's screen (an IR camera, no frames) there is nothing to ask.</summary>
    public override bool WaitsForPerson => EndedWithoutVerdict && Shown.Payload is WebcamReport { AsksPerson: true, PersonSawPicture: null };

    public override void Attach() => LoadCameras();

    private void LoadCameras()
    {
        if (Module is not { } cam) return;
        Cameras = cam.Devices();
        CameraId ??= Cameras.FirstOrDefault()?.Id;
        Duration = cam.Duration;
    }

    public async Task RefreshCamerasAsync()
    {
        LoadCameras();
        await Diagnostics.RedetectAsync();
    }

    public void PickCamera(ChangeEventArgs e)
    {
        CameraId = e.Value?.ToString() is { Length: > 0 } v ? v : null;
        if (Module is { } cam) cam.DeviceId = CameraId;
    }

    public void PickDuration(ChangeEventArgs e)
    {
        if (!int.TryParse(e.Value?.ToString(), out var seconds)) return;
        Duration = TimeSpan.FromSeconds(seconds);
        if (Module is { } cam) cam.Duration = Duration;
    }

    protected override async Task RunAsync()
    {
        if (Module is not { } cam) { await Diagnostics.RunAsync(Slug); return; }
        cam.DeviceId = CameraId;
        cam.Duration = Duration;
        if (Cameras.FirstOrDefault(d => d.Id == CameraId) is not { } picked) { await Diagnostics.RunAsync(cam.Name); return; }
        var key = InstanceKeys.From(picked.Id);
        if (!Diagnostics.InstancesOf(cam).Any(i => i.Key == key)) await Diagnostics.RedetectAsync();
        await Diagnostics.RunInstanceAsync(cam.Name, key);
    }

    public override void Cancel() => Module?.Cancel();

    /// <summary>"Do you see yourself?": saved with the measured verdict, on the result shown.</summary>
    public void Answer(bool seen)
    {
        var shown = Shown;
        if (shown.Payload is not WebcamReport rep) return;
        // After Pass/Fail camera the person's verdict stays; the answer is added to the report beside the measured one.
        var personEntered = Page.PersonResults.TryGetValue(Slug, out var entered) && ReferenceEquals(entered, shown);
        var updated = personEntered ? shown with { Payload = rep with { PersonSawPicture = seen } } : WebcamVerdicts.WithPersonAnswer(shown, seen);
        WebcamVerdicts.SaveAnswer(Store, updated);
        if (personEntered) Page.PersonResults[Slug] = updated;
        // Yes or No to "Do you see yourself?" is the verdict: the test moves on without a Pass or Fail click.
        Page.PersonFinished(this);
    }

    protected override DiagnosticResult ResultForVerdict => Shown;

    protected override string VerdictText(DiagnosticStatus status) => status switch
    {
        DiagnosticStatus.Ok => L("Interactive.Webcam.OutcomeVerified"),
        DiagnosticStatus.Warning => L("Interactive.Webcam.OutcomePassedWithNotes"),
        DiagnosticStatus.Error => L("Interactive.Webcam.OutcomeFailed"),
        _ => CoreText.L("Status.NotRun"),
    };
}
