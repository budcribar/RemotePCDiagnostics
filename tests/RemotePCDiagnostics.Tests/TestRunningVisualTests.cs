using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests;

/// <summary>Verifies that every >=30s diagnostic/stress test has a valid animated isometric GIF, a reduced-motion static PNG fallback,
/// and renders cleanly through <see cref="TestRunningVisual"/>.</summary>
public class TestRunningVisualTests
{
    private static string RepoRoot
    {
        get
        {
            for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
                if (File.Exists(Path.Combine(d.FullName, "RemotePCDiagnostics.sln"))) return d.FullName;
            throw new DirectoryNotFoundException("Could not locate repository root containing RemotePCDiagnostics.sln.");
        }
    }
    private static string AssetsDir => Path.Combine(RepoRoot, "src", "RemotePCDiagnostics.UI", "wwwroot", "img", "tests");

    public static TheoryData<string, string> ModuleToAssetCases => new()
    {
        { ModuleSlugs.CpuStress, "cpu-stress" },
        { ModuleSlugs.GpuStress, "gpu-stress" },
        { ModuleSlugs.GpuMemory, "vram" },
        { ModuleSlugs.MemoryTest, "memory-test" },
        { ModuleSlugs.DiskSpeed, "disk-speed" },
        { ModuleSlugs.DriveHealth, "drive-health" },
        { ModuleSlugs.DriveSelfTest, "drive-health" },
        { ModuleSlugs.DiskSpace, "disk-scan" },
        { ModuleSlugs.DuplicateFiles, "disk-scan" },
        { ModuleSlugs.DiskSurfaceScan, "disk-scan" },
        { ModuleSlugs.Cooling, "cooling" },
        { ModuleSlugs.NetworkTest, "network-test" },
        { ModuleSlugs.Network, "wifi" },
        { ModuleSlugs.WifiConnect, "wifi" },
        { ModuleSlugs.EthernetPort, "ethernet" },
        { ModuleSlugs.NpuTest, "npu-test" },
        { ModuleSlugs.MicToSpeaker, "audio-test" },
        { ModuleSlugs.SpeakerToMic, "audio-test" },
        { ModuleSlugs.Sound, "sound" },
        { ModuleSlugs.SoundCheck, "sound" },
        { ModuleSlugs.AudioDevices, "sound" },
        { ModuleSlugs.SfcVerifyOnly, "sfc-scan" },
        { ModuleSlugs.DismScanHealth, "dism-scan" },
        { ModuleSlugs.WindowsMaintenance, "windows-maintenance" },
        { ModuleSlugs.SecurityAudit, "security-audit" },
        { ModuleSlugs.SecurityEssentials, "security-essentials" },
        { ModuleSlugs.Osquery, "hardware-inventory" },
        { ModuleSlugs.Sensors, "sensors" },
        { ModuleSlugs.DeviceSensors, "device-sensors" },
        { ModuleSlugs.DeviceDrivers, "device-drivers" },
        { ModuleSlugs.UsbPorts, "usb" },
        { ModuleSlugs.UsbPortCheck, "usb" },
        { ModuleSlugs.Displays, "displays" },
        { ModuleSlugs.DisplayOutputCheck, "displays" },
        { ModuleSlugs.BiosFirmware, "bios" },
        { ModuleSlugs.ResourceHogs, "resource-hogs" },
        { ModuleSlugs.BatteryPower, "battery" },
        { ModuleSlugs.BatteryDrain, "battery" },
        { ModuleSlugs.ChargerReplug, "charger" },
        { ModuleSlugs.SleepWake, "sleep-wake" },
        { ModuleSlugs.Services, "services" },
        { ModuleSlugs.EventLog, "event-log" },
        { ModuleSlugs.Crashes, "crashes" },
        { ModuleSlugs.Programs, "programs" },
        { ModuleSlugs.StartupItems, "programs" },
        { ModuleSlugs.MemoryScan, "resource-hogs" },
        { ModuleSlugs.StorageScan, "disk-scan" },
        { ModuleSlugs.OfficeAddins, "programs" },
        { ModuleSlugs.DeveloperSetup, "developer-setup" },
        { ModuleSlugs.Webcam, "webcam" },
        { ModuleSlugs.VideoPlayback, "video-playback" },
        { "benchmark", "benchmark" },
    };

    [Fact]
    public void A_check_without_its_own_picture_has_none_on_the_Checks_page_but_the_benchmark_one_elsewhere()
    {
        Assert.Null(TestRunningVisual.OwnAssetSlugFor("SomePluginCheck"));
        Assert.Equal("benchmark", TestRunningVisual.AssetSlugFor("SomePluginCheck"));
    }

    [Theory]
    [MemberData(nameof(ModuleToAssetCases))]
    public void Every_long_running_test_maps_to_an_existing_animation_and_reduced_motion_still(string inputSlug, string expectedAsset)
    {
        Assert.Equal(expectedAsset, TestRunningVisual.AssetSlugFor(inputSlug));

        // Animated WebP (a fifth of the size of the GIFs they were made from) and a still WebP frame for reduced motion, dark and light.
        foreach (var dir in new[] { AssetsDir, Path.Combine(AssetsDir, "light") })
        {
            var animated = Path.Combine(dir, $"{expectedAsset}.webp");
            Assert.True(File.Exists(animated), $"Missing animation: {animated}");
            var bytes = File.ReadAllBytes(animated);
            Assert.True(bytes.Length > 10_000, $"Expected an animation > 10 KB for {animated}");
            Assert.True(IsWebP(bytes), $"Not a WebP file: {animated}");
            Assert.True(HasChunk(bytes, "ANIM"), $"Not an animated WebP: {animated}");

            var still = Path.Combine(dir, $"{expectedAsset}-still.webp");
            Assert.True(File.Exists(still), $"Missing still frame: {still}");
            bytes = File.ReadAllBytes(still);
            Assert.True(bytes.Length > 2_000, $"Expected a still frame > 2 KB for {still}");
            Assert.True(IsWebP(bytes), $"Not a WebP file: {still}");
            Assert.False(HasChunk(bytes, "ANIM"), $"The still frame is animated: {still}");
        }
    }

    private static bool IsWebP(byte[] b) =>
        b.Length > 12 && System.Text.Encoding.ASCII.GetString(b, 0, 4) == "RIFF" && System.Text.Encoding.ASCII.GetString(b, 8, 4) == "WEBP";

    private static bool HasChunk(byte[] b, string fourCc) => System.Text.Encoding.ASCII.GetString(b, 0, Math.Min(b.Length, 64)).Contains(fourCc);

    [Fact]
    public async Task TestRunningVisual_renders_the_animation_and_a_reduced_motion_still()
    {
        using var services = new ServiceCollection().BuildServiceProvider();
        using var renderer = new HtmlRenderer(services, NullLoggerFactory.Instance);

        var html = await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var parameters = ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                [nameof(TestRunningVisual.Slug)] = ModuleSlugs.DiskSpeed,
                [nameof(TestRunningVisual.TestId)] = "diskspeed-visual",
            });
            var output = await renderer.RenderComponentAsync<TestRunningVisual>(parameters);
            return output.ToHtmlString();
        });

        Assert.Contains("data-testid=\"diskspeed-visual\"", html);
        Assert.Contains("data-visual=\"disk-speed\"", html);
        Assert.Contains("media=\"(prefers-reduced-motion: reduce)\"", html);
        Assert.Contains("running-visual-dark", html);
        Assert.Contains("running-visual-light", html);
        Assert.Contains("_content/RemotePCDiagnostics.UI/img/tests/disk-speed-still.webp", html);
        Assert.Contains("_content/RemotePCDiagnostics.UI/img/tests/disk-speed.webp", html);
        Assert.Contains("_content/RemotePCDiagnostics.UI/img/tests/light/disk-speed-still.webp", html);
        Assert.Contains("_content/RemotePCDiagnostics.UI/img/tests/light/disk-speed.webp", html);
        Assert.Contains("width=\"220\" height=\"124\"", html);
        Assert.DoesNotContain("running-visual-caption", html);

        var withCaption = await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var parameters = ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                [nameof(TestRunningVisual.Slug)] = ModuleSlugs.SpeakerToMic,
                [nameof(TestRunningVisual.Caption)] = "Playing test tone",
            });
            var output = await renderer.RenderComponentAsync<TestRunningVisual>(parameters);
            return output.ToHtmlString();
        });

        Assert.Contains("data-visual=\"audio-test\"", withCaption);
        Assert.Contains("running-visual-caption", withCaption);
        Assert.Contains("Playing test tone", withCaption);
    }

    [Fact]
    public void ModuleUiHost_links_test_visual_assets()
    {
        var csproj = File.ReadAllText(Path.Combine(RepoRoot, "src", "RemotePCDiagnostics.ModuleUiHost", "RemotePCDiagnostics.ModuleUiHost.csproj"));
        Assert.Contains(@"RemotePCDiagnostics.UI\wwwroot\img\tests\**", csproj);
    }
}
