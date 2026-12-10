using System.Diagnostics;
using System.Globalization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Simulation;
using RemotePCDiagnostics.Core.Webcam;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Linux webcam access via V4L2 sysfs (<c>/sys/class/video4linux/video*</c>) and <c>ffmpeg</c> raw grayscale capture.
/// </summary>
[HardwareAccess]
public sealed class LinuxWebcamIo(LinuxSystemFiles? files = null, SystemCommandRunner? commands = null) : IWebcamIo
{
    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;

    public IReadOnlyList<WebcamDevice> ListDevices() => DiscoverDevices(_files);

    public bool IsCameraBlockedByPrivacy() => false;

    public static IReadOnlyList<WebcamDevice> DiscoverDevices(LinuxSystemFiles files)
    {
        var entries = files.Names("/sys/class/video4linux");
        var list = new List<WebcamDevice>();
        foreach (var entry in entries)
        {
            if (!entry.StartsWith("video", StringComparison.Ordinal)) continue;
            var dir = "/sys/class/video4linux/" + entry;
            // Multi-node V4L2 devices expose index 0 for video capture and index 1+ for metadata
            var index = files.Text(dir + "/index");
            if (index is not null && index != "0") continue;

            var name = files.Text(dir + "/name") ?? entry;
            var uevent = files.Text(dir + "/device/uevent") ?? "";
            var subsys = files.LinkName(dir + "/device/subsystem") ?? "";
            var bus = subsys.Equals("usb", StringComparison.OrdinalIgnoreCase)
                || uevent.Contains("USB", StringComparison.OrdinalIgnoreCase)
                || name.Contains("USB", StringComparison.OrdinalIgnoreCase)
                ? WebcamBus.Usb
                : WebcamBus.BuiltIn;
            var kind = name.Contains("IR", StringComparison.Ordinal) || name.Contains("Infrared", StringComparison.OrdinalIgnoreCase)
                ? WebcamKind.Infrared
                : WebcamKind.Color;

            list.Add(new WebcamDevice("/dev/" + entry, name, bus, kind));
        }
        return list;
    }

    public async Task<WebcamCaptureResult> CaptureAsync(WebcamCaptureRequest request, CancellationToken ct)
    {
        var width = Math.Clamp(request.MaxWidth > 0 ? Math.Min(request.MaxWidth, 320) : 160, 64, 640);
        var height = Math.Clamp(request.MaxHeight > 0 ? Math.Min(request.MaxHeight, 240) : 120, 48, 480);
        var fps = Math.Clamp(request.MaxFps > 0 ? Math.Min(request.MaxFps, 15) : 10, 1, 30);
        var secs = Math.Max(1.0, request.Duration.TotalSeconds);

        var psi = new ProcessStartInfo("ffmpeg")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("-hide_banner");
        psi.ArgumentList.Add("-loglevel");
        psi.ArgumentList.Add("error");
        psi.ArgumentList.Add("-f");
        psi.ArgumentList.Add("v4l2");
        psi.ArgumentList.Add("-i");
        psi.ArgumentList.Add(request.DeviceId);
        psi.ArgumentList.Add("-t");
        psi.ArgumentList.Add(secs.ToString("0.##", CultureInfo.InvariantCulture));
        psi.ArgumentList.Add("-vf");
        psi.ArgumentList.Add($"fps={fps},scale={width}:{height},format=gray");
        psi.ArgumentList.Add("-f");
        psi.ArgumentList.Add("rawvideo");
        psi.ArgumentList.Add("-");

        Process? proc;
        try { proc = Process.Start(psi); }
        catch (Exception ex)
        {
            throw new WebcamDeviceException("ffmpeg is required to capture webcam frames on Linux: " + ex.Message, ex);
        }
        if (proc is null)
            throw new WebcamDeviceException("Failed to start ffmpeg for webcam capture.");

        using var procRef = proc;
        using var reg = ct.Register(() => { try { procRef.Kill(entireProcessTree: true); } catch { } });
        var stderrTask = procRef.StandardError.ReadToEndAsync(ct);

        var frameSize = width * height;
        var buffer = new byte[frameSize];
        var stdout = proc.StandardOutput.BaseStream;
        var sw = Stopwatch.StartNew();
        var frameCount = 0;

        while (!ct.IsCancellationRequested)
        {
            var read = 0;
            while (read < frameSize)
            {
                var n = await stdout.ReadAsync(buffer.AsMemory(read, frameSize - read), ct).ConfigureAwait(false);
                if (n == 0) break;
                read += n;
            }
            if (read < frameSize) break;
            frameCount++;
            request.OnFrame(new WebcamFrame(width, height, buffer, sw.Elapsed));
        }

        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        var stderr = (await stderrTask.ConfigureAwait(false)).Trim();

        if (frameCount == 0 && proc.ExitCode != 0)
        {
            if (stderr.Contains("Device or resource busy", StringComparison.OrdinalIgnoreCase))
                throw new WebcamBusyException("The camera is in use by another application.");
            if (stderr.Contains("Permission denied", StringComparison.OrdinalIgnoreCase))
                throw new WebcamAccessDeniedException("Permission denied opening " + request.DeviceId + ". Add the user to the 'video' group.");
            throw new WebcamDeviceException(string.IsNullOrWhiteSpace(stderr) ? $"Could not capture from {request.DeviceId}." : stderr);
        }

        // Keep reference to commands so DI constructor signature matches other Linux sources cleanly
        _ = commands;
        return new WebcamCaptureResult(width, height, fps, "V4L2/gray");
    }
}
