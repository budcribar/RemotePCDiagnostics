using System.Globalization;
using System.Net;
using RemotePCDiagnostics.Composition.Linux;
using RemotePCDiagnostics.Composition.Linux.Checks;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Display;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Tests.Composition;

/// <summary>
/// The Linux readers and checks that bring Linux up to the Windows app: the charger replug test's power line, the network card's hardware
/// (Network's adapter card and the Ethernet port test), the Ethernet port test's link reading, Displays' graphics resets from the kernel
/// log, the disk speed test's folder, and the benchmark's measurements. Sample files are as Ubuntu 24.04 shows them; they run on any OS.
/// </summary>
public sealed class LinuxParityTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("rpcd-linux-parity-").FullName;
    private LinuxSystemFiles Files => new(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
    }

    private void Write(string linuxPath, string text)
    {
        var path = Files.Path(linuxPath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text + "\n");
    }

    private void Dir(string linuxPath) => Directory.CreateDirectory(Files.Path(linuxPath));

    private void Link(string linuxPath, string target)
    {
        var path = Files.Path(linuxPath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var linkTarget = OperatingSystem.IsWindows() ? target.Replace(':', '_').Replace('/', '\\') : target;
        Directory.CreateSymbolicLink(path, linkTarget);
    }

    // ---- charger replug: the power line ----

    private void Supply(string name, string type, params (string File, string Value)[] values)
    {
        Write($"/sys/class/power_supply/{name}/type", type);
        foreach (var (file, value) in values) Write($"/sys/class/power_supply/{name}/{file}", value);
    }

    [Fact]
    public void Power_line_reads_the_charger_and_battery_like_the_taskbar()
    {
        Supply("AC", "Mains", ("online", "1"));
        Supply("BAT0", "Battery", ("status", "Charging"), ("capacity", "62"));
        Supply("hidpp_battery_0", "Battery", ("scope", "Device"), ("status", "Discharging"), ("capacity", "10")); // a mouse's: left out
        var state = new LinuxPowerLineSource(Files).Read();
        Assert.Equal(new PowerLineState(true, true, 62), state);
    }

    [Fact]
    public void Power_line_unplugged_and_without_a_charger_entry()
    {
        Supply("BAT0", "Battery", ("status", "Discharging"), ("capacity", "40"));
        Assert.Equal(new PowerLineState(false, false, 40), new LinuxPowerLineSource(Files).Read());
    }

    [Fact]
    public void Power_line_on_a_desktop_has_no_battery_and_nothing_to_read_is_null()
    {
        Assert.Null(new LinuxPowerLineSource(Files).Read());
        Supply("AC", "Mains", ("online", "1"));
        var desktop = new LinuxPowerLineSource(Files).Read();
        Assert.NotNull(desktop);
        Assert.False(desktop.HasBattery);
    }

    // ---- network card hardware ----

    private void Interface(string name, string deviceTarget, int type = 1, string carrier = "1", string speed = "1000", string duplex = "full",
        string address = "3c:7c:3f:01:02:03", int assign = 0, int index = 2)
    {
        var dir = $"/sys/class/net/{name}/";
        Write(dir + "type", type.ToString(CultureInfo.InvariantCulture));
        Write(dir + "carrier", carrier);
        Write(dir + "speed", speed);
        Write(dir + "duplex", duplex);
        Write(dir + "address", address);
        Write(dir + "addr_assign_type", assign.ToString(CultureInfo.InvariantCulture));
        Write(dir + "ifindex", index.ToString(CultureInfo.InvariantCulture));
        Write(dir + "operstate", carrier == "1" ? "up" : "down");
        Link(dir + "device", deviceTarget);
    }

    [Fact]
    public async Task Network_card_hardware_reads_wired_and_wireless_cards_with_their_interrupts()
    {
        var pci = "/sys/devices/pci0000:00/0000:00:1f.6";
        Write(pci + "/irq", "16");
        Dir(pci + "/msi_irqs/130");
        Dir(pci + "/msi_irqs/131");
        Interface("enp0s31f6", "../../../devices/pci0000:00/0000:00:1f.6");
        Write("/run/udev/data/n2", "E:ID_MODEL_FROM_DATABASE=Ethernet Connection (17) I219-LM");
        var wifi = "/sys/devices/pci0000:00/0000:00:14.3";
        Dir(wifi);
        Interface("wlp0s20f3", "../../../devices/pci0000:00/0000:00:14.3", carrier: "0", address: "aa:bb:cc:dd:ee:ff", assign: 3, index: 3);
        Dir("/sys/class/net/wlp0s20f3/wireless");
        Write("/sys/class/net/lo/type", "772"); // no device behind it: left out

        var snapshot = await new LinuxNicHardwareSource(Files).ReadAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(snapshot);
        Assert.True(snapshot.InterruptsRead);
        var wired = Assert.Single(snapshot.Adapters, a => a.Name == "enp0s31f6");
        Assert.Equal(NicMedium.Ethernet, wired.Medium);
        Assert.Equal(@"PCI\0000:00:1f.6", wired.PnpDeviceId);
        Assert.Equal("Ethernet Connection (17) I219-LM", wired.Description);
        Assert.Equal("3c:7c:3f:01:02:03", wired.PermanentAddress);
        Assert.Equal(true, wired.Connected);
        Assert.Equal(true, wired.FullDuplex);
        Assert.Equal(1_000_000_000, wired.ReceiveBps);
        var radio = Assert.Single(snapshot.Adapters, a => a.Name == "wlp0s20f3");
        Assert.Equal(NicMedium.WiFi, radio.Medium);
        Assert.Equal("", radio.PermanentAddress); // a random address isn't the card's own, and there's no ethtool here
        Assert.Equal(false, radio.Connected);
        Assert.Null(radio.ReceiveBps);
        Assert.Equal(2, snapshot.Adapters.Count);
        Assert.Equal(new long[] { 16, 130, 131 }, Assert.Single(snapshot.Devices!, d => d.DeviceId == wired.PnpDeviceId).Interrupts.Order());
    }

    [Theory]
    [InlineData("Permanent address: 3c:7c:3f:01:02:03\n", "3c:7c:3f:01:02:03")]
    [InlineData("Permanent address: 00:00:00:00:00:00\n", null)]
    [InlineData("Cannot get permanent address\n", null)]
    public void Parses_the_burned_in_address_from_ethtool(string output, string? expected) =>
        Assert.Equal(expected, LinuxNicHardwareSource.ParsePermanentAddress(output));

    // ---- Ethernet port test ----

    [Fact]
    public void Ethernet_port_reads_link_addresses_and_counters()
    {
        Interface("enp0s31f6", "../../../devices/pci0000:00/0000:00:1f.6");
        Write("/sys/class/net/enp0s31f6/statistics/rx_packets", "1200");
        Write("/sys/class/net/enp0s31f6/statistics/tx_packets", "800");
        Dir("/var/lib/NetworkManager");
        Write("/var/lib/NetworkManager/internal-1234-enp0s31f6.lease", "ADDRESS=192.168.1.20");
        var io = new LinuxEthernetPortIo(Files, _ => new PortAddresses(IPAddress.Parse("192.168.1.20"), IPAddress.Parse("255.255.255.0"), HasGateway: true));

        var link = io.Read("enp0s31f6");

        Assert.NotNull(link);
        Assert.True(link.Up);
        Assert.Equal(1_000_000_000, link.SpeedBps);
        Assert.Equal(IPAddress.Parse("192.168.1.20"), link.Ipv4);
        Assert.False(link.Autoconfig);
        Assert.True(link.HasGateway);
        Assert.True(link.HasDhcpServer);
        Assert.Equal(1200, link.NonUnicastIn);
        Assert.Equal(800, link.NonUnicastOut);
        Assert.Null(io.Read("eth9"));
        Assert.Equal(TimeSpan.FromSeconds(15), ((IEthernetPortIo)io).LoopbackAddressWait);
    }

    [Fact]
    public void Ethernet_port_on_a_loopback_plug_has_no_address_and_no_lease()
    {
        Interface("enp0s31f6", "../../../devices/pci0000:00/0000:00:1f.6", index: 5);
        var link = new LinuxEthernetPortIo(Files, _ => new PortAddresses(null, null, false)).Read("enp0s31f6");
        Assert.NotNull(link);
        Assert.True(link.Up);
        Assert.Null(link.Ipv4);
        Assert.False(link.HasDhcpServer);
        Write("/run/systemd/netif/leases/5", "ADDRESS=10.0.0.5"); // systemd-networkd's lease
        Assert.True(new LinuxEthernetPortIo(Files, _ => null).Read("enp0s31f6")!.HasDhcpServer);
    }

    // ---- Displays: graphics resets in the kernel log ----

    private static readonly DateTimeOffset T0 = new(2026, 12, 8, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Kernel_gpu_resets_become_display_driver_resets_tied_to_the_right_driver()
    {
        var entries = new[]
        {
            new JournalEntry(T0, 3, "kernel", "amdgpu 0000:03:00.0: amdgpu: GPU reset begin!", "", true),
            new JournalEntry(T0.AddDays(-3), 3, "kernel", "i915 0000:00:02.0: [drm] GPU HANG: ecode 12:1:85dffffb, in gnome-shell [1550]", "", true),
            new JournalEntry(T0.AddDays(-5), 4, "kernel", "NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.", "", true),
            new JournalEntry(T0, 4, "kernel", "usb 1-2: new high-speed USB device number 5", "", true),
        };
        var resets = LinuxDisplaysCheck.Resets(entries);
        Assert.Equal(new[] { "amdkmdag", "igfx", "nvlddmkm" }, resets.Select(r => r.Data[0]));
        Assert.All(resets, r => Assert.True(GraphicsDriverCrashes.IsResetEvent(r)));
        Assert.Equal("The graphics driver found the GPU hung and reset it", LinuxDisplaysCheck.WhatOf(entries[1].Message));
        Assert.Equal("The NVIDIA driver reported a GPU error (Xid)", LinuxDisplaysCheck.WhatOf(entries[2].Message));
    }

    [Fact]
    public void Displays_resets_card_says_what_the_kernel_logged()
    {
        var resets = LinuxDisplaysCheck.Resets([new JournalEntry(T0, 3, "kernel", "amdgpu 0000:03:00.0: amdgpu: GPU reset begin!", "", true)]);
        var card = Assert.Single(LinuxDisplaysCheck.Build(new DisplaySnapshot([]), resets).Cards, c => c.Id == "resets");
        Assert.Equal("The graphics driver reset the GPU", Assert.Single(card.Rows).Values[1]);

        var none = Assert.Single(LinuxDisplaysCheck.Build(new DisplaySnapshot([]), []).Cards, c => c.Id == "resets");
        Assert.Equal("The kernel logged no graphics hangs or resets.", none.EmptyText);
        var unread = Assert.Single(LinuxDisplaysCheck.Build(new DisplaySnapshot([]), null).Cards, c => c.Id == "resets");
        Assert.Equal("The kernel log couldn't be read.", unread.ErrorText);
    }

    // ---- disk speed test folder ----

    [Fact]
    public void Disk_speed_test_folder_is_one_the_user_can_write_on_each_drive()
    {
        string[] mounts = ["/", "/home", "/media/ann/USB"];
        Assert.Equal("/home", PhysicalDiskTestFileSystem.MountOf("/home/ann/.local/share", mounts));
        Assert.Equal("/", PhysicalDiskTestFileSystem.MountOf("/var/tmp", mounts));
        Assert.Equal("/", PhysicalDiskTestFileSystem.MountOf("/homework", mounts));
        var local = "/home/ann/.local/share";
        Assert.Equal(Path.Combine(local, "RemotePCDiagnostics", PhysicalDiskTestFileSystem.FolderName),
            PhysicalDiskTestFileSystem.LinuxTestFolder("/home", local, mounts));
        Assert.Equal(Path.Combine("/var/tmp", PhysicalDiskTestFileSystem.FolderName), PhysicalDiskTestFileSystem.LinuxTestFolder("/", local, mounts));
        Assert.Equal(Path.Combine("/media/ann/USB", PhysicalDiskTestFileSystem.FolderName),
            PhysicalDiskTestFileSystem.LinuxTestFolder("/media/ann/USB", local, mounts));
    }

    // ---- benchmarks ----

    [Fact]
    public async Task Benchmark_idle_sample_reads_cpu_and_paging_between_two_readings()
    {
        Write("/proc/stat", "cpu  1000 0 500 8000 500 0 0 0 0 0\ncpu0 500 0 250 4000 250 0 0 0 0 0");
        Write("/proc/vmstat", "nr_free_pages 100\npgmajfault 50\npswpout 10");
        var probes = new LinuxBenchmarkProbes(Files, delay: (_, _) =>
        {
            Write("/proc/stat", "cpu  1100 0 600 8700 600 0 0 0 0 0");
            Write("/proc/vmstat", "nr_free_pages 100\npgmajfault 80\npswpout 30");
            return Task.CompletedTask;
        });

        var sample = await probes.SampleIdleAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.NotNull(sample);
        Assert.Equal(20, sample.CpuPercent); // 200 busy jiffies of 1000
        Assert.True(sample.PagesPerSec > 0);
    }

    [Theory]
    [InlineData(1000L, 800L, 50L, 10.0, 20.0, 5.0)]
    [InlineData(1000L, 1000L, 0L, 4.0, 0.0, 0.0)]
    public void Benchmark_idle_math(long total, long idle, long paging, double seconds, double cpu, double pages)
    {
        var s = LinuxBenchmarkProbes.Idle((0, 0), (total, idle), paging, seconds);
        Assert.NotNull(s);
        Assert.Equal(cpu, s.CpuPercent);
        Assert.Equal(pages, s.PagesPerSec);
        Assert.Null(LinuxBenchmarkProbes.Idle((10, 5), (10, 5), 0, 1));
    }

    [Fact]
    public async Task Benchmark_idle_resources_count_memory_in_use_and_processes_but_not_kernel_threads()
    {
        Write("/proc/meminfo", "MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:    8000000 kB");
        void Proc(int pid, string name, int ppid) => Write($"/proc/{pid}/stat", $"{pid} ({name}) S {ppid} 1 1 0 -1");
        Proc(1, "systemd", 0);
        Proc(2, "kthreadd", 0);
        Proc(3, "rcu_gp", 2);
        Proc(900, "gnome-shell", 1);
        Proc(950, "Web Content (x)", 900);
        Proc(1200, "RemotePCDiagnos", 900);
        Proc(1201, "journalctl", 1200);
        Write("/proc/self/stat", "1 (x) S 0");

        var sample = await new LinuxBenchmarkProbes(Files, ownPid: 1200).ReadIdleResourcesAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(sample);
        Assert.Equal(7812.5, sample.MemoryUsedMb);
        Assert.Equal(3, sample.BackgroundProcesses); // systemd, gnome-shell, the browser tab; not kernel threads, this app or what it ran
    }

    [Fact]
    public void Benchmark_parses_the_process_stat_line_with_spaces_and_brackets_in_the_name()
    {
        Assert.Equal<(int, string, int)?>((950, "Web Content (x)", 900), LinuxBenchmarkProbes.ParseStat("950 (Web Content (x)) S 900 950 950 0 -1"));
        Assert.Null(LinuxBenchmarkProbes.ParseStat("garbage"));
    }

    [Fact]
    public void Benchmark_counts_enabled_autostart_entries_with_the_users_overriding_the_systems()
    {
        Write("/etc/xdg/autostart/org.gnome.Evolution-alarm-notify.desktop", "[Desktop Entry]\nName=Evolution Alarm Notify");
        Write("/etc/xdg/autostart/gnome-keyring-ssh.desktop", "[Desktop Entry]\nName=SSH Key Agent");
        Write("/etc/xdg/autostart/tracker.desktop", "[Desktop Entry]\nName=Tracker\nHidden=true");
        Write("/home/ann/.config/autostart/gnome-keyring-ssh.desktop", "[Desktop Entry]\nX-GNOME-Autostart-enabled=false");
        Write("/home/ann/.config/autostart/discord.desktop", "[Desktop Entry]\nName=Discord");
        var probes = new LinuxBenchmarkProbes(Files);
        Assert.Equal(2, probes.AutostartCount("/home/ann/.config")); // Evolution and Discord
        Assert.Equal(2, probes.AutostartCount(null)); // Evolution and the system's SSH key agent
    }

    [Fact]
    public async Task Benchmark_conditions_read_power_temperature_and_the_cpu_speed_cap()
    {
        Supply("AC", "Mains", ("online", "0"));
        Supply("BAT0", "Battery", ("status", "Discharging"), ("capacity", "70"));
        Write("/sys/class/hwmon/hwmon3/name", "k10temp");
        Write("/sys/class/hwmon/hwmon3/temp1_input", "48250");
        foreach (var (cpu, cap) in new[] { ("cpu0", 4_200_000), ("cpu1", 2_100_000) })
        {
            Write($"/sys/devices/system/cpu/{cpu}/cpufreq/cpuinfo_max_freq", "4200000");
            Write($"/sys/devices/system/cpu/{cpu}/cpufreq/scaling_max_freq", cap.ToString(CultureInfo.InvariantCulture));
        }
        Write("/sys/firmware/acpi/platform_profile", "low-power");
        var probes = new LinuxBenchmarkProbes(Files);

        var c = probes.ReadConditions();

        Assert.Equal(true, c.OnBattery);
        Assert.Equal(48.25, c.CpuTemperatureC);
        Assert.Equal(50, c.PerformanceLimitPercent);
        Assert.Equal("battery", c.PerformanceLimitPowerSource);
        Assert.NotNull(c.PowerPlan);
        var limit = await probes.ReadPerformanceLimitAsync(TestContext.Current.CancellationToken);
        Assert.Equal(new RemotePCDiagnostics.Core.Benchmarks.PerformanceLimitSample(50, "battery"), limit);
    }

    [Fact]
    public void Benchmark_reads_start_up_times_from_systemd_as_boot_records()
    {
        static string Entry(DateTimeOffset t, string message, params (string Field, long Usec)[] parts)
        {
            var d = new Dictionary<string, string>
            {
                ["__REALTIME_TIMESTAMP"] = (t.ToUnixTimeMilliseconds() * 1000).ToString(CultureInfo.InvariantCulture),
                ["MESSAGE_ID"] = LinuxBenchmarkProbes.StartupFinishedId,
                ["MESSAGE"] = message,
            };
            foreach (var (field, usec) in parts) d[field] = usec.ToString(CultureInfo.InvariantCulture);
            return System.Text.Json.JsonSerializer.Serialize(d);
        }
        var output = string.Join('\n',
            Entry(T0.AddDays(-1), "Startup finished in 1min 2.500s (userspace) = 1min 2.500s."),
            Entry(T0, "Startup finished in 4.1s (firmware) + 2.0s (loader) + 1.6s (kernel) + 6.3s (userspace) = 14.0s.",
                ("FIRMWARE_USEC", 4_100_000), ("LOADER_USEC", 2_000_000), ("KERNEL_USEC", 1_600_000), ("USERSPACE_USEC", 6_300_000)),
            "not json");

        var boots = LinuxBenchmarkProbes.ParseStartups(output);

        Assert.Equal(2, boots.Count);
        var newest = RemotePCDiagnostics.Core.Benchmarks.BootRecord.From(boots[0]);
        Assert.NotNull(newest);
        Assert.Equal(14.0, newest.BootSeconds, 3);
        Assert.Equal(62.5, RemotePCDiagnostics.Core.Benchmarks.BootRecord.From(boots[1])!.BootSeconds, 3);
    }

    [Theory]
    [InlineData("Startup finished in 2.1s (kernel) + 8.4s (userspace) = 10.512s.", 10512.0)]
    [InlineData("Startup finished in 1min 2.500s (userspace) = 1min 2.500s.", 62500.0)]
    [InlineData("Startup finished in 900ms (userspace) = 900ms.", 900.0)]
    [InlineData("no total here", -1.0)]
    public void Benchmark_reads_systemds_total_start_up_time(string message, double ms)
    {
        var total = LinuxBenchmarkProbes.TotalFromMessage(message);
        if (ms < 0) Assert.Null(total);
        else
        {
            Assert.NotNull(total);
            Assert.Equal(ms, total.Value, 3);
        }
    }
}
