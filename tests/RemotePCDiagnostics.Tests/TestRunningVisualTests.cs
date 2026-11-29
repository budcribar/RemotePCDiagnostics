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
        { ModuleSlugs.WifiConfig, "wifi" },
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
        { ModuleSlugs.BsodHistory, "crashes" },
        { ModuleSlugs.Programs, "programs" },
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
    public void Every_long_running_test_maps_to_existing_gif_and_reduced_motion_png(string inputSlug, string expectedAsset)
    {
        Assert.Equal(expectedAsset, TestRunningVisual.AssetSlugFor(inputSlug));

        var gifPath = Path.Combine(AssetsDir, $"{expectedAsset}.gif");
        var pngPath = Path.Combine(AssetsDir, $"{expectedAsset}.png");
        var lightGifPath = Path.Combine(AssetsDir, "light", $"{expectedAsset}.gif");
        var lightPngPath = Path.Combine(AssetsDir, "light", $"{expectedAsset}.png");

        foreach (var path in new[] { gifPath, lightGifPath })
        {
            Assert.True(File.Exists(path), $"Missing GIF: {path}");
            var bytes = File.ReadAllBytes(path);
            Assert.True(bytes.Length > 10_000, $"Expected animated GIF > 10 KB for {path}");
            Assert.Equal("GIF89a", System.Text.Encoding.ASCII.GetString(bytes, 0, 6));
        }

        foreach (var path in new[] { pngPath, lightPngPath })
        {
            Assert.True(File.Exists(path), $"Missing PNG: {path}");
            var bytes = File.ReadAllBytes(path);
            Assert.True(bytes.Length > 5_000, $"Expected static PNG > 5 KB for {path}");
            Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47 }, bytes[..4]);
        }
    }

    [Fact]
    public async Task TestRunningVisual_renders_gif_and_prefers_reduced_motion_source()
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
        Assert.Contains("_content/RemotePCDiagnostics.UI/img/tests/disk-speed.png", html);
        Assert.Contains("_content/RemotePCDiagnostics.UI/img/tests/disk-speed.gif", html);
        Assert.Contains("_content/RemotePCDiagnostics.UI/img/tests/light/disk-speed.png", html);
        Assert.Contains("_content/RemotePCDiagnostics.UI/img/tests/light/disk-speed.gif", html);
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
