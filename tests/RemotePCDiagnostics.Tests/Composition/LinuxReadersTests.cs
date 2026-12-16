using RemotePCDiagnostics.Composition.Linux;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Tests.Composition;

/// <summary>
/// The Linux readers (<see cref="LinuxReaders"/>) over folders of sample kernel files shaped like a real laptop's /sys and /proc, so they
/// run on any OS. The files are as Ubuntu 24.04 shows them on a Lenovo IdeaPad and an HP laptop.
/// </summary>
public sealed class LinuxReadersTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("rpcd-linux-sys-").FullName;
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

    /// <summary>A sysfs link: <paramref name="linuxPath"/> points at <paramref name="target"/> (relative, as the kernel's are).</summary>
    private void Link(string linuxPath, string target)
    {
        var path = Files.Path(linuxPath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var linkTarget = OperatingSystem.IsWindows() ? target.Replace(':', '_').Replace('/', '\\') : target;
        Directory.CreateSymbolicLink(path, linkTarget);
    }

    private const string CpuInfo = """
        processor	: 0
        vendor_id	: AuthenticAMD
        model name	: AMD Ryzen 7 5700U with Radeon Graphics
        cpu MHz		: 1400.000
        physical id	: 0
        siblings	: 4
        core id		: 0
        cpu cores	: 2

        processor	: 1
        vendor_id	: AuthenticAMD
        model name	: AMD Ryzen 7 5700U with Radeon Graphics
        cpu MHz		: 1400.000
        physical id	: 0
        core id		: 0

        processor	: 2
        vendor_id	: AuthenticAMD
        model name	: AMD Ryzen 7 5700U with Radeon Graphics
        cpu MHz		: 1400.000
        physical id	: 0
        core id		: 1

        processor	: 3
        vendor_id	: AuthenticAMD
        model name	: AMD Ryzen 7 5700U with Radeon Graphics
        cpu MHz		: 1400.000
        physical id	: 0
        core id		: 1
        """;

    private void LenovoLaptop()
    {
        Write("/sys/class/dmi/id/sys_vendor", "LENOVO");
        Write("/sys/class/dmi/id/product_name", "82R4");
        Write("/sys/class/dmi/id/product_version", "IdeaPad 3 15ALC6");
        Write("/sys/class/dmi/id/board_vendor", "LENOVO");
        Write("/sys/class/dmi/id/board_name", "LNVNB161216");
        Write("/sys/class/dmi/id/board_version", "SDK0T76479 WIN");
        Write("/sys/class/dmi/id/bios_vendor", "LENOVO");
        Write("/sys/class/dmi/id/bios_version", "GLCN58WW");
        Write("/sys/class/dmi/id/bios_date", "03/15/2024");
        Write("/sys/class/dmi/id/bios_release", "1.58");
        Write("/proc/sys/kernel/hostname", "budslaptop");
        Write("/proc/sys/kernel/osrelease", "6.8.0-49-generic");
        Write("/proc/cpuinfo", CpuInfo);
        Write("/proc/meminfo", "MemTotal:       16303940 kB\nMemFree:         1200000 kB\nMemAvailable:    8151970 kB\nSwapTotal:       4194300 kB\nSwapFree:        4094300 kB\nCommitted_AS:   12000000 kB");
        Write("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "4370000");

        // An NVMe SSD, a USB stick, and a loop device (a snap), which isn't a disk.
        Link("/sys/block/nvme0n1", "../devices/pci0000:00/0000:00:02.4/0000:02:00.0/nvme/nvme0/nvme0n1");
        Write("/sys/devices/pci0000:00/0000:00:02.4/0000:02:00.0/nvme/nvme0/nvme0n1/size", "1000215216");
        Write("/sys/devices/pci0000:00/0000:00:02.4/0000:02:00.0/nvme/nvme0/nvme0n1/queue/rotational", "0");
        Write("/sys/devices/pci0000:00/0000:00:02.4/0000:02:00.0/nvme/nvme0/nvme0n1/removable", "0");
        Write("/sys/devices/pci0000:00/0000:00:02.4/0000:02:00.0/nvme/nvme0/nvme0n1/dev", "259:0");
        Write("/sys/devices/pci0000:00/0000:00:02.4/0000:02:00.0/nvme/nvme0/nvme0n1/device/model", "WDC PC SN530 SDBPNPZ-512G-1114");
        Write("/sys/devices/pci0000:00/0000:00:02.4/0000:02:00.0/nvme/nvme0/nvme0n1/device/serial", "21123M800123");
        Directory.CreateDirectory(Files.Path("/sys/devices/pci0000:00/0000:00:02.4/0000:02:00.0/nvme/nvme0/nvme0n1/nvme0n1p1"));
        Directory.CreateDirectory(Files.Path("/sys/devices/pci0000:00/0000:00:02.4/0000:02:00.0/nvme/nvme0/nvme0n1/nvme0n1p2"));
        Link("/sys/block/sda", "../devices/pci0000:00/0000:00:08.1/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0/block/sda");
        var sda = "/sys/devices/pci0000:00/0000:00:08.1/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0/block/sda";
        Write(sda + "/size", "60437492");
        Write(sda + "/queue/rotational", "1");
        Write(sda + "/removable", "1");
        Write(sda + "/dev", "8:0");
        Write(sda + "/device/vendor", "SanDisk ");
        Write(sda + "/device/model", "Ultra Fit       ");
        Write("/run/udev/data/b8:0", "S:disk/by-id/usb-SanDisk_Ultra_Fit\nE:ID_BUS=usb\nE:ID_SERIAL_SHORT=4C530001230807117394\nE:ID_MODEL=Ultra_Fit");
        Link("/sys/block/loop0", "../devices/virtual/block/loop0");

        // Graphics: the Ryzen's Radeon.
        Directory.CreateDirectory(Files.Path("/sys/devices/pci0000:00/0000:00:08.1/0000:04:00.0/drm/card0"));
        Link("/sys/class/drm/card0", "../../devices/pci0000:00/0000:00:08.1/0000:04:00.0/drm/card0");
        Link("/sys/class/drm/card0/device", "../../../0000:04:00.0");
        Write("/sys/devices/pci0000:00/0000:00:08.1/0000:04:00.0/vendor", "0x1002");
        Write("/sys/devices/pci0000:00/0000:00:08.1/0000:04:00.0/device", "0x164c");
        Link("/sys/devices/pci0000:00/0000:00:08.1/0000:04:00.0/driver", "../../../../bus/pci/drivers/amdgpu");
        Link("/sys/class/drm/card0-eDP-1", "../../devices/pci0000:00/0000:00:08.1/0000:04:00.0/drm/card0/card0-eDP-1");
        Write("/sys/devices/pci0000:00/0000:00:08.1/0000:04:00.0/drm/card0/card0-eDP-1/status", "connected");
        Write("/sys/devices/pci0000:00/0000:00:08.1/0000:04:00.0/drm/card0/card0-eDP-1/modes", "1920x1080\n1680x1050");

        // Wi-Fi (up), the loopback, and Docker's bridge (virtual).
        Write("/sys/class/net/wlp1s0/operstate", "up");
        Write("/sys/class/net/wlp1s0/flags", "0x1003");
        Write("/sys/class/net/wlp1s0/ifindex", "3");
        Write("/sys/class/net/wlp1s0/address", "aa:bb:cc:dd:ee:ff");
        Write("/sys/class/net/wlp1s0/statistics/rx_packets", "123456");
        Write("/sys/class/net/wlp1s0/statistics/rx_errors", "0");
        Directory.CreateDirectory(Files.Path("/sys/class/net/wlp1s0/wireless"));
        Directory.CreateDirectory(Files.Path("/sys/class/net/wlp1s0/device"));
        Write("/run/udev/data/n3", "E:ID_MODEL_FROM_DATABASE=Wi-Fi 6 AX200\nE:ID_VENDOR_FROM_DATABASE=Intel Corporation");
        Write("/sys/class/net/lo/operstate", "unknown");
        Write("/sys/class/net/lo/type", "772");
        Write("/sys/class/net/docker0/operstate", "down");
        Write("/sys/class/net/docker0/flags", "0x1003");
    }

    [Fact]
    public async Task Hardware_inventory_reads_the_firmware_processor_drives_graphics_and_adapters()
    {
        LenovoLaptop();
        var inv = await new LinuxHardwareInventorySource(Files).ReadAsync(null, CancellationToken.None);

        var system = Assert.Single(inv.System.Items);
        // Lenovo: the marketing model is product_version, as Windows' reader shows it.
        Assert.Equal(("LENOVO", "IdeaPad 3 15ALC6", "82R4"), (system.HardwareVendor, system.HardwareModel, system.HardwareVersion));
        Assert.Equal("budslaptop", system.Hostname);
        Assert.Equal("AMD Ryzen 7 5700U with Radeon Graphics", system.CpuBrand);
        Assert.Equal((2, 4, 1), (system.CpuPhysicalCores, system.CpuLogicalCores, system.CpuSockets));
        Assert.Equal(16303940L * 1024, system.PhysicalMemoryBytes);
        Assert.Equal("", system.HardwareSerial); // root's only

        var cpu = Assert.Single(inv.Cpus.Items);
        Assert.Equal((2, 4, 4370), (cpu.NumberOfCores, cpu.LogicalProcessors, cpu.MaxClockSpeedMhz));
        Assert.Equal("AuthenticAMD", cpu.Manufacturer);

        Assert.True(inv.Memory.Success);
        Assert.True(inv.Memory.FromFallback);

        Assert.Equal(2, inv.Disks.Items.Count);
        var nvme = inv.Disks.Items[0];
        Assert.Equal(("NVMe", "WDC PC SN530 SDBPNPZ-512G-1114", "21123M800123", 2), (nvme.Type, nvme.HardwareModel, nvme.Serial, nvme.Partitions));
        Assert.Equal(1000215216L * 512, nvme.SizeBytes);
        var usb = inv.Disks.Items[1];
        Assert.Equal(("USB", "SanDisk", "Ultra Fit", "4C530001230807117394", "Removable media"), (usb.Type, usb.Manufacturer, usb.HardwareModel, usb.Serial, usb.Description));

        var gpu = Assert.Single(inv.Gpus.Items);
        Assert.Equal("Advanced Micro Devices, Inc. [AMD/ATI]", gpu.Manufacturer);
        Assert.Equal("amdgpu (kernel 6.8.0-49-generic)", gpu.DriverVersion);
        Assert.Equal("1920x1080", gpu.VideoMode);

        var wifi = Assert.Single(inv.NetworkAdapters.Items);
        Assert.Equal(("wlp1s0", "Wi-Fi 6 AX200", "Intel Corporation", "Wireless", "Connected"), (wifi.Name, wifi.Description, wifi.Manufacturer, wifi.Type, wifi.Status));

        var bios = Assert.Single(inv.Bios.Items);
        Assert.Equal(("LENOVO", "GLCN58WW", "2024-03-15", "1.58"), (bios.Vendor, bios.Version, bios.Date, bios.Revision));
    }

    [Fact]
    public async Task Hardware_inventory_without_firmware_details_still_reads_the_processor()
    {
        Write("/proc/cpuinfo", CpuInfo);
        var inv = await new LinuxHardwareInventorySource(Files).ReadAsync(null, CancellationToken.None);
        Assert.True(inv.System.Success);
        Assert.False(inv.Bios.Success);
        Assert.Single(inv.Cpus.Items);
    }

    [Fact]
    public void Lspci_fields_split_on_quotes_without_a_regex()
    {
        var f = LinuxHardwareInventorySource.LspciFields("00:02.0 \"VGA compatible controller\" \"Intel Corporation\" \"Alder Lake-P GT2 [Iris Xe Graphics]\" -r0c -p00 \"Hewlett-Packard Company\" \"Device 8a29\"");
        Assert.Equal(["00:02.0", "VGA compatible controller", "Intel Corporation", "Alder Lake-P GT2 [Iris Xe Graphics]", "-r0c", "-p00", "Hewlett-Packard Company", "Device 8a29"], f);
    }

    private void Battery(string name, IDictionary<string, string> values)
    {
        foreach (var (file, value) in values) Write($"/sys/class/power_supply/{name}/{file}", value);
    }

    [Fact]
    public async Task Battery_reads_energy_in_microwatt_hours_and_the_charger()
    {
        Battery("AC", new Dictionary<string, string> { ["type"] = "Mains", ["online"] = "1" });
        Battery("BAT0", new Dictionary<string, string>
        {
            ["type"] = "Battery", ["status"] = "Charging", ["technology"] = "Li-poly", ["model_name"] = "L19M3PF4", ["manufacturer"] = "Celxpert",
            ["serial_number"] = "1234", ["energy_full_design"] = "56500000", ["energy_full"] = "48025000", ["energy_now"] = "24012500",
            ["power_now"] = "15200000", ["voltage_now"] = "11950000", ["voltage_min_design"] = "11520000", ["capacity"] = "50",
            ["cycle_count"] = "212", ["capacity_level"] = "Normal",
        });
        // A wireless mouse's battery isn't the laptop's.
        Battery("hidpp_battery_0", new Dictionary<string, string> { ["type"] = "Battery", ["scope"] = "Device", ["capacity"] = "80" });

        var source = new LinuxBatteryPowerSource(Files);
        var b = Assert.Single((await source.ReadBatteriesAsync(CancellationToken.None))!);
        Assert.Equal(("L19M3PF4", "Celxpert", "Li-poly", "AC Power"), (b.Model, b.Manufacturer, b.Chemistry, b.State));
        Assert.Equal((56500, 48025, 212, 50), (b.DesignCapacity, b.MaxCapacity, b.CycleCount, b.PercentRemaining));
        Assert.Equal(85, b.HealthPercent);
        Assert.True(b.IsOnAc);
        Assert.Equal((true, false, 15200, (int?)null), (b.IsCharging, b.IsDischarging, b.ChargeRateMw, b.DischargeRateMw));
        Assert.Equal((11950, 11520, false), (b.VoltageMv, b.DesignVoltageMv, b.Critical));
        Assert.Equal("BAT0", b.InstanceName);
    }

    [Fact]
    public async Task Linux_report_names_a_power_profile_not_a_Windows_power_plan()
    {
        Battery("AC", new Dictionary<string, string> { ["type"] = "Mains", ["online"] = "1" });
        Write("/sys/firmware/acpi/platform_profile", "low-power");

        var report = (AreaReport)(await new BatteryPowerModule(new LinuxBatteryPowerSource(Files)).RefreshAsync(null, TestContext.Current.CancellationToken)).Payload!;
        var plan = report.Cards.Single(c => c.Id == "plan");
        Assert.Equal(("Power profile", "Low power"), (plan.Title, plan.Headline));
        Assert.Equal(["Active power profile", "Low power"], plan.Rows[0].Values);
        Assert.Equal("Switch to Balanced profile", Assert.Single(plan.Actions!).ButtonText);
        Assert.DoesNotContain("Windows", plan.Title + plan.Meta + string.Join(" ", plan.Rows.SelectMany(r => r.Values)) + plan.Note);

        // Windows (and simulated/replayed Windows PCs, which run on Linux) keep the power plan wording.
        Assert.Equal("Windows power plan", BatteryPowerModule.Build([], "Balanced").Cards.Single(c => c.Id == "plan").Title);
    }

    [Fact]
    public async Task Battery_in_microamp_hours_is_turned_into_milliwatt_hours_with_the_design_voltage()
    {
        Battery("ADP1", new Dictionary<string, string> { ["type"] = "Mains", ["online"] = "0" });
        Battery("BAT1", new Dictionary<string, string>
        {
            ["type"] = "Battery", ["status"] = "Discharging", ["charge_full_design"] = "4000000", ["charge_full"] = "3000000",
            ["charge_now"] = "1500000", ["current_now"] = "1000000", ["voltage_now"] = "11000000", ["voltage_min_design"] = "11000000",
            ["health"] = "Good",
        });
        var b = Assert.Single((await new LinuxBatteryPowerSource(Files).ReadBatteriesAsync(CancellationToken.None))!);
        Assert.Equal((44000, 33000, 16500), (b.DesignCapacity, b.MaxCapacity, b.RemainingMwh));
        Assert.Equal(50, b.PercentRemaining);
        Assert.Equal("Battery Power", b.State);
        Assert.Equal(11000, b.DischargeRateMw);
        Assert.Equal("OK", b.DeviceStatus);
    }

    [Fact]
    public async Task A_desktop_has_no_batteries_and_a_power_profile()
    {
        Battery("AC", new Dictionary<string, string> { ["type"] = "Mains", ["online"] = "1" });
        Write("/sys/firmware/acpi/platform_profile", "low-power");
        var source = new LinuxBatteryPowerSource(Files);
        Assert.Empty((await source.ReadBatteriesAsync(CancellationToken.None))!);
        Assert.Equal("Low power", await source.ReadActivePlanAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Battery_recognizes_usbc_pd_adapter_charge_limit_and_charger_wattage()
    {
        Battery("ucsi-source-psy-USBC000:001", new Dictionary<string, string>
        {
            ["type"] = "USB_PD", ["online"] = "1", ["voltage_max"] = "20000000", ["current_max"] = "3250000",
        });
        Battery("BAT0", new Dictionary<string, string>
        {
            ["type"] = "Battery", ["status"] = "Not charging", ["model_name"] = "RH03045XL", ["manufacturer"] = "Hewlett-Packard",
            ["energy_full_design"] = "45000000", ["energy_full"] = "41400000", ["energy_now"] = "33120000",
            ["capacity"] = "80", ["cycle_count"] = "42", ["charge_control_end_threshold"] = "80",
        });

        var source = new LinuxBatteryPowerSource(Files);
        var b = Assert.Single((await source.ReadBatteriesAsync(CancellationToken.None))!);
        Assert.True(b.IsOnAc);
        Assert.Equal("AC Power", b.State);
        Assert.Equal(80, b.ChargeLimitPercent);
        Assert.Equal(92, b.HealthPercent);

        var charger = await source.ReadChargerAsync(CancellationToken.None);
        Assert.NotNull(charger);
        Assert.Equal("65 W", charger!.RatedWattage);
        var usbc = Assert.Single(charger.UsbC!);
        Assert.Equal("OK", usbc.Status);
        Assert.False(usbc.HasProblem);
    }

    [Fact]
    public async Task Battery_falls_back_to_upower_when_sysfs_is_empty_and_enriches_missing_fields()
    {
        const string upowerDump = """
            Device: /org/freedesktop/UPower/devices/line_power_AC
              native-path:          AC
              power supply:         yes
              line-power
                online:             yes

            Device: /org/freedesktop/UPower/devices/battery_BAT0
              native-path:          BAT0
              vendor:               Hewlett-Packard
              model:                Primary
              serial:               12345
              power supply:         yes
              battery
                present:             yes
                state:               charging
                energy:              30.0 Wh
                energy-full:         45.0 Wh
                energy-full-design:  50.0 Wh
                energy-rate:         18.5 W
                voltage:             12.4 V
                charge-cycles:       88
                percentage:          67%
                temperature:         32.4 degrees C
                capacity:            90%
                technology:          lithium-ion

            Device: /org/freedesktop/UPower/devices/battery_hidpp_battery_0
              native-path:          hidpp_battery_0
              power supply:         no
              battery
                percentage:          40%

            Device: /org/freedesktop/UPower/devices/DisplayDevice
              power supply:         yes
              battery
                percentage:          67%
            """;

        var runner = new SystemCommandRunner(new FakeLauncher((cmd, _) =>
            cmd == "upower"
                ? new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, upowerDump, "")
                : new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "")));

        // 1) Pure upower fallback when /sys/class/power_supply has no entries at all.
        var fallback = Assert.Single((await new LinuxBatteryPowerSource(Files, runner).ReadBatteriesAsync(CancellationToken.None))!);
        Assert.Equal(("Primary", "Hewlett-Packard", "Li-ion", "AC Power"), (fallback.Model, fallback.Manufacturer, fallback.Chemistry, fallback.State));
        Assert.Equal((50000, 45000, 30000, 88, 67), (fallback.DesignCapacity, fallback.MaxCapacity, fallback.RemainingMwh, fallback.CycleCount, fallback.PercentRemaining));
        Assert.Equal((true, true, false, 18500, 12400, 32.4), (fallback.PowerOnline, fallback.IsCharging, fallback.IsDischarging, fallback.ChargeRateMw, fallback.VoltageMv, fallback.TemperatureC));

        // 2) Enrichment when sysfs has BAT0 but omits cycle_count and energy_full_design.
        Battery("AC", new Dictionary<string, string> { ["type"] = "Mains", ["online"] = "1" });
        Battery("BAT0", new Dictionary<string, string> { ["type"] = "Battery", ["status"] = "Charging", ["capacity"] = "67" });
        var enriched = Assert.Single((await new LinuxBatteryPowerSource(Files, runner).ReadBatteriesAsync(CancellationToken.None))!);
        Assert.Equal((50000, 45000, 88), (enriched.DesignCapacity, enriched.MaxCapacity, enriched.CycleCount));
        Assert.Equal(90, enriched.HealthPercent);
    }

    private const string UdisksDump = """
        /org/freedesktop/UDisks2/block_devices/nvme0n1:
          org.freedesktop.UDisks2.Block:
            Device:                     /dev/nvme0n1
            Drive:                      '/org/freedesktop/UDisks2/drives/WDC_PC_SN530_21123M800123'
            Size:                       512110190592

        /org/freedesktop/UDisks2/block_devices/sda:
          org.freedesktop.UDisks2.Block:
            Device:                     /dev/sda
            Drive:                      '/org/freedesktop/UDisks2/drives/ST1000LM035_WDE1234'

        /org/freedesktop/UDisks2/drives/WDC_PC_SN530_21123M800123:
          org.freedesktop.UDisks2.Drive:
            Model:                      WDC PC SN530 SDBPNPZ-512G-1114
            Serial:                     21123M800123
          org.freedesktop.UDisks2.NVMe.Controller:
            ControllerID:               0
            SmartCriticalWarning:
            SmartPowerOnHours:          4321
            SmartTemperature:           311
            SmartUpdated:               1733700000

        /org/freedesktop/UDisks2/drives/ST1000LM035_WDE1234:
          org.freedesktop.UDisks2.Drive:
            Model:                      ST1000LM035-1RK172
          org.freedesktop.UDisks2.Drive.Ata:
            SmartEnabled:               true
            SmartFailing:               false
            SmartNumAttributesFailing:  1
            SmartPowerOnSeconds:        36000000
            SmartTemperature:           313.15
            SmartUpdated:               1733700000
        """;

    [Fact]
    public void Udisks_dump_gives_each_drive_its_smart_health()
    {
        var objects = LinuxDriveSource.ParseDump(UdisksDump);
        var nvme = LinuxDriveSource.SmartOf(objects, "/dev/nvme0n1")!;
        Assert.Equal("Healthy", LinuxDriveSource.Health(nvme));
        var hdd = LinuxDriveSource.SmartOf(objects, "/dev/sda")!;
        Assert.Equal("Warning", LinuxDriveSource.Health(hdd)); // one attribute past its threshold
        Assert.Null(LinuxDriveSource.SmartOf(objects, "/dev/sdb"));

        Assert.Equal("Unhealthy", LinuxDriveSource.Health(new Dictionary<string, string> { ["SmartFailing"] = "true" }));
        Assert.Equal("Warning", LinuxDriveSource.Health(new Dictionary<string, string> { ["SmartCriticalWarning"] = "['temperature']" }));
        Assert.Equal("Unhealthy", LinuxDriveSource.Health(new Dictionary<string, string> { ["SmartCriticalWarning"] = "['spare', 'readonly']" }));
        Assert.Equal("", LinuxDriveSource.Health(new Dictionary<string, string>()));
    }

    [Fact]
    public async Task Drives_without_udisks_are_listed_with_a_notice()
    {
        LenovoLaptop();
        var list = await new LinuxDriveSource(Files).ReadDrivesAsync(CancellationToken.None);
        Assert.NotNull(list);
        Assert.Equal(LinuxDriveSource.NoUdisksNotice, list.Notice);
        var nvme = list.Drives[0];
        Assert.Equal(("WDC PC SN530 SDBPNPZ-512G-1114", "SSD", "NVMe", ""), (nvme.Name, nvme.MediaType, nvme.BusType, nvme.Health));
        Assert.Equal("HDD", list.Drives[1].MediaType);

        var objects = LinuxDriveSource.ParseDump(UdisksDump);
        var withSmart = new LinuxDriveSource(Files).Drive(LinuxBlockDevices.Read(Files)[0], LinuxDriveSource.SmartOf(objects, "/dev/nvme0n1"));
        Assert.Equal(("Healthy", 38, 4321L), (withSmart.Health, withSmart.TemperatureC, withSmart.PowerOnHours));
    }

    [Fact]
    public void Volumes_are_disk_partitions_once_each_without_snaps()
    {
        var mounts = LinuxDriveSource.Mounts([
            "/dev/nvme0n1p2 / btrfs rw,relatime,subvol=/@ 0 0",
            "/dev/nvme0n1p2 /home btrfs rw,relatime,subvol=/@home 0 0",
            "/dev/nvme0n1p1 /boot/efi vfat rw 0 0",
            "/dev/loop3 /snap/firefox/5361 squashfs ro,nodev 0 0",
            "tmpfs /run tmpfs rw 0 0",
            "/dev/sda1 /media/bud/My\\040Stick exfat rw 0 0",
            "/dev/sr0 /media/cdrom iso9660 ro 0 0",
        ]).DistinctBy(m => m.Source).ToList();
        Assert.Equal(["/", "/boot/efi", "/media/bud/My Stick"], mounts.Select(m => m.MountPoint));
        Assert.Equal("/", new DriveCapacityInfo("/", "/", "ext4", 100, 50).Letter);
        Assert.Equal("C:", new DriveCapacityInfo("C:\\", "OS", "NTFS", 100, 50).Letter);
    }

    [Fact]
    public async Task Resource_hogs_read_proc()
    {
        LenovoLaptop();
        Write("/proc/uptime", "93784.52 350000.10");
        Write("/proc/stat", "cpu  1 2 3\nbtime 1733600000\nprocesses 1234");
        // Field 2 is "(Web Content)": a name with a space and parentheses. utime 300 + stime 100 ticks = 4 s; starttime 5000 ticks; rss 2560 pages.
        Write("/proc/4242/stat", "4242 (Web (Content)) S 1000 4242 4242 0 -1 4194560 0 0 0 0 300 100 0 0 20 0 30 0 5000 1000000000 2560 18446744073709551615");
        Write("/proc/4242/status", "Name:\tWeb Content\nRssAnon:\t   8192 kB");
        Write("/proc/4242/io", "read_bytes: 4096\nwrite_bytes: 1024");
        // A kernel thread: no memory of its own.
        Write("/proc/2/stat", "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 2 0 0 18446744073709551615");

        var source = new LinuxResourceHogsSource(Files, clockTicks: 100, pageSize: 4096);
        var up = (await source.ReadUptimeAsync(CancellationToken.None))!;
        Assert.Equal((1, 2, 3), (up.Days, up.Hours, up.Minutes));

        var p = Assert.Single((await source.ReadProcessesAsync(CancellationToken.None))!);
        Assert.Equal(("Web (Content)", 4242, 1000), (p.Name, p.Pid, p.ParentPid));
        Assert.Equal((2560L * 4096, 4000L, 5120L, 8192L * 1024), (p.ResidentBytes, p.CpuTimeMs, p.DiskBytes, p.PrivateBytes));
        Assert.Equal(1733600000L + 50, p.StartTime);

        var mem = (await source.ReadMemoryAsync(CancellationToken.None)).Memory!;
        Assert.Equal(16303940L * 1024, mem.TotalBytes);
        Assert.Equal(8151970L * 1024, mem.AvailableBytes);
        Assert.Equal((100000L * 1024, 4194300L * 1024), (mem.PagefileUsedBytes!.Value, mem.PagefileSizeBytes!.Value));
        Assert.Equal(4, await source.ReadLogicalProcessorsAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Network_reads_adapters_addresses_gateways_and_dns()
    {
        LenovoLaptop();
        Write("/run/systemd/resolve/resolv.conf", "# real servers\nnameserver 192.168.1.1\nnameserver 1.1.1.1");
        Write("/etc/resolv.conf", "nameserver 127.0.0.53");
        var adapters = (await new LinuxNetworkSource(Files).ReadAdaptersAsync(CancellationToken.None))!;
        Assert.Equal(["docker0", "wlp1s0"], adapters.Select(a => a.Name));
        var wifi = adapters[1];
        Assert.Equal(("2", true, true, 123456L), (wifi.ConnectionStatus, wifi.Physical, wifi.Enabled, wifi.PacketsIn));
        Assert.True(wifi.IsConnected);
        Assert.False(adapters[0].Physical);

        var addresses = LinuxNetworkSource.Addresses("""[{"ifindex":1,"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1"}]},{"ifindex":3,"ifname":"wlp1s0","addr_info":[{"family":"inet","local":"192.168.1.44","prefixlen":24}]}]""");
        Assert.Equal([("lo", "127.0.0.1"), ("wlp1s0", "192.168.1.44")], addresses);
        Assert.Equal("192.168.1.1", LinuxNetworkSource.Gateways("""[{"dst":"default","gateway":"192.168.1.1","dev":"wlp1s0","protocol":"dhcp"}]""")["wlp1s0"]);
        Assert.Equal(["192.168.1.1", "1.1.1.1"], new LinuxNetworkSource(Files).DnsServers());
    }

    [Fact]
    public void Sensors_read_hwmon_with_libre_hardware_monitor_names()
    {
        Write("/proc/cpuinfo", CpuInfo.Replace("AMD Ryzen 7 5700U with Radeon Graphics", "Intel(R) Core(TM) i7-1165G7 @ 2.80GHz"));
        Write("/sys/class/hwmon/hwmon0/name", "coretemp");
        Write("/sys/class/hwmon/hwmon0/temp1_input", "61000");
        Write("/sys/class/hwmon/hwmon0/temp1_label", "Package id 0");
        Write("/sys/class/hwmon/hwmon0/temp1_crit", "100000");
        Write("/sys/class/hwmon/hwmon0/temp2_input", "58000");
        Write("/sys/class/hwmon/hwmon0/temp2_label", "Core 0");
        Write("/sys/class/hwmon/hwmon1/name", "nvme");
        Write("/sys/class/hwmon/hwmon1/temp1_input", "38850");
        Write("/sys/class/hwmon/hwmon1/temp1_label", "Composite");
        Write("/sys/class/hwmon/hwmon1/device/model", "WDC PC SN530");
        Write("/sys/class/hwmon/hwmon2/name", "thinkpad");
        Write("/sys/class/hwmon/hwmon2/fan1_input", "2400");

        var provider = new LinuxHwmonSensorProvider(Files);
        Assert.True(provider.CheckAvailability().IsAvailable);
        var r = provider.Read().Readings;
        var package = Assert.Single(r, x => x.SensorName == "CPU Package");
        Assert.Equal((HardwareKind.Cpu, 61.0, 100.0), (package.HardwareType, package.Value!.Value, package.Max!.Value));
        Assert.StartsWith("Intel", package.HardwareName); // so the Intel thresholds apply
        Assert.Contains(r, x => x.SensorName == "CPU Core #1");
        var drive = Assert.Single(r, x => x.HardwareType == HardwareKind.Storage);
        Assert.Equal(("WDC PC SN530", "Composite"), (drive.HardwareName, drive.SensorName));
        var fan = Assert.Single(r, x => x.SensorType == SensorKind.Fan);
        Assert.Equal((2400.0, "Fan #1"), (fan.Value!.Value, fan.SensorName));
        Assert.Equal(SensorLevel.Ok, SensorThresholds.Evaluate(package));
    }

    [Fact]
    public void No_hwmon_is_unavailable_not_a_failure()
    {
        Assert.False(new LinuxHwmonSensorProvider(Files).CheckAvailability().IsAvailable);
    }

    [Fact]
    public void Package_temperature_comes_from_the_thermal_zone_when_coretemp_is_absent()
    {
        Write("/proc/cpuinfo", CpuInfo.Replace("AMD Ryzen 7 5700U with Radeon Graphics", "Intel(R) Core(TM) i5-7200U CPU @ 2.50GHz"));
        Write("/sys/class/thermal/thermal_zone0/type", "x86_pkg_temp");
        Write("/sys/class/thermal/thermal_zone0/temp", "72000");
        Write("/sys/class/thermal/thermal_zone1/type", "acpitz");
        Write("/sys/class/thermal/thermal_zone1/temp", "48000");
        Write("/sys/class/drm/card0/device/hwmon/hwmon4/name", "i915");
        Write("/sys/class/drm/card0/device/hwmon/hwmon4/temp1_input", "61000");

        var provider = new LinuxHwmonSensorProvider(Files);
        Assert.True(provider.CheckAvailability().IsAvailable);
        var r = provider.Read().Readings;
        var package = Assert.Single(r, x => x.SensorName == "CPU Package");
        Assert.Equal((HardwareKind.Cpu, 72.0), (package.HardwareType, package.Value));
        Assert.StartsWith("Intel", package.HardwareName);
        Assert.Equal(SensorLevel.Ok, SensorThresholds.Evaluate(package));
        Assert.DoesNotContain(r, x => x.IsApproximate);
        var gpu = Assert.Single(r, x => x.HardwareType == HardwareKind.Gpu);
        Assert.Equal(("Intel graphics", "GPU Core", 61.0), (gpu.HardwareName, gpu.SensorName, gpu.Value));
    }

    [Fact]
    public void Coretemp_package_is_not_duplicated_by_the_thermal_zone_or_the_drm_link()
    {
        Write("/proc/cpuinfo", CpuInfo);
        Write("/sys/class/hwmon/hwmon0/name", "coretemp");
        Write("/sys/class/hwmon/hwmon0/temp1_input", "61000");
        Write("/sys/class/hwmon/hwmon0/temp1_label", "Package id 0");
        Write("/sys/class/hwmon/hwmon0/temp1_crit", "100000");
        Write("/sys/class/thermal/thermal_zone0/type", "x86_pkg_temp");
        Write("/sys/class/thermal/thermal_zone0/temp", "61000");
        Write("/sys/class/drm/card0/device/hwmon/hwmon0/name", "coretemp");
        Write("/sys/class/drm/card0/device/hwmon/hwmon0/temp1_input", "61000");
        Write("/sys/class/drm/card0/device/hwmon/hwmon0/temp1_label", "Package id 0");

        var r = new LinuxHwmonSensorProvider(Files).Read().Readings;
        Assert.Single(r, x => x.SensorName == "CPU Package");
    }

    [Fact]
    public void Acpi_zone_is_an_approximate_cpu_temperature_only_when_nothing_else_exists()
    {
        Write("/sys/class/thermal/thermal_zone0/type", "acpitz");
        Write("/sys/class/thermal/thermal_zone0/temp", "55000");
        var r = new LinuxHwmonSensorProvider(Files).Read().Readings;
        var approx = Assert.Single(r);
        Assert.True(approx.IsApproximate);
        Assert.Equal((HardwareKind.Cpu, 55.0), (approx.HardwareType, approx.Value));
    }

    [Fact]
    public void Nvidia_smi_fallback_reports_gpu_temperature_and_latches_off_when_absent()
    {
        var calls = 0;
        var okRunner = new SystemCommandRunner(new FakeLauncher((_, _) =>
        {
            calls++;
            return new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "NVIDIA GeForce RTX 4070, 67\n", "");
        }));
        var readings = new LinuxHwmonSensorProvider(Files, okRunner).Read().Readings;
        var gpu = Assert.Single(readings, x => x.HardwareType == HardwareKind.Gpu && x.SensorType == SensorKind.Temperature);
        Assert.Equal("NVIDIA GeForce RTX 4070", gpu.HardwareName);
        Assert.Equal("GPU Core", gpu.SensorName);
        Assert.Equal(67.0, gpu.Value);
        Assert.Equal(1, calls);

        // When nvidia-smi isn't installed / fails, it latches off after the first probe.
        var failCalls = 0;
        var failRunner = new SystemCommandRunner(new FakeLauncher((_, _) =>
        {
            failCalls++;
            return new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "not found");
        }));
        var provider = new LinuxHwmonSensorProvider(Files, failRunner);
        Assert.Empty(provider.Read().Readings);
        Assert.Empty(provider.Read().Readings);
        Assert.Equal(1, failCalls);
    }

    [Fact]
    public void Linux_gpu_load_sampler_reads_amdgpu_busy_percent()
    {
        Write("/sys/class/drm/card0/device/gpu_busy_percent", "87");
        using var sampler = new LinuxGpuLoadSampler(Files, cardName: "card0", driverName: "amdgpu", vendorId: 0x1002);
        Assert.Equal(87.0, sampler.Sample());
    }

    [Fact]
    public void Linux_gpu_load_sampler_reads_intel_i915_fdinfo_engine_delta_and_deduplicates_clients()
    {
        long clockNs = 1_000_000_000L;
        Write("/proc/self/fdinfo/12", """
            drm-driver:	i915
            drm-client-id:	42
            drm-engine-render:	1000000000 ns
            drm-engine-video:	500000000 ns
            """);
        // Duplicate fd for the same DRM client must not double-count utilization.
        Write("/proc/self/fdinfo/13", """
            drm-driver:	i915
            drm-client-id:	42
            drm-engine-render:	1000000000 ns
            drm-engine-video:	500000000 ns
            """);

        using var sampler = new LinuxGpuLoadSampler(Files, driverName: "i915", vendorId: 0x8086, nowNs: () => clockNs);

        // Advance 1 second: render engine ran for 850 ms -> 85.0 %, video ran for 100 ms -> 10.0 %. Busiest wins.
        clockNs += 1_000_000_000L;
        Write("/proc/self/fdinfo/12", """
            drm-driver:	i915
            drm-client-id:	42
            drm-engine-render:	1850000000 ns
            drm-engine-video:	600000000 ns
            """);
        Write("/proc/self/fdinfo/13", """
            drm-driver:	i915
            drm-client-id:	42
            drm-engine-render:	1850000000 ns
            drm-engine-video:	600000000 ns
            """);

        Assert.Equal(85.0, sampler.Sample());
    }

    [Fact]
    public void Linux_gpu_load_sampler_reads_intel_xe_fdinfo_cycles_ratio()
    {
        long clockNs = 1_000_000_000L;
        Write("/proc/self/fdinfo/20", """
            drm-driver:	xe
            drm-client-id:	7
            drm-cycles-rcs:	1000
            drm-total-cycles-rcs:	2000
            """);

        using var sampler = new LinuxGpuLoadSampler(Files, driverName: "xe", vendorId: 0x8086, nowNs: () => clockNs);

        clockNs += 1_000_000_000L;
        Write("/proc/self/fdinfo/20", """
            drm-driver:	xe
            drm-client-id:	7
            drm-cycles-rcs:	1920
            drm-total-cycles-rcs:	3000
            """);

        // (1920 - 1000) / (3000 - 2000) * 100 = 92.0 %
        Assert.Equal(92.0, sampler.Sample());
    }

    [Fact]
    public void Linux_gpu_load_sampler_falls_back_to_nvidia_smi_and_latches_off_when_absent()
    {
        var okRunner = new SystemCommandRunner(new FakeLauncher((_, _) =>
            new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, "94\n", "")));
        using (var ok = new LinuxGpuLoadSampler(Files, okRunner, driverName: "nvidia", vendorId: 0x10DE))
            Assert.Equal(94.0, ok.Sample());

        var failCalls = 0;
        var failRunner = new SystemCommandRunner(new FakeLauncher((_, _) =>
        {
            failCalls++;
            return new RemotePCDiagnostics.Core.Osquery.ProcessResult(1, "", "not found");
        }));
        using var fail = new LinuxGpuLoadSampler(Files, failRunner, driverName: "nvidia", vendorId: 0x10DE);
        Assert.Null(fail.Sample());
        Assert.Null(fail.Sample());
        Assert.Equal(1, failCalls);
    }

    private sealed class FakeLauncher(Func<string, IReadOnlyList<string>, RemotePCDiagnostics.Core.Osquery.ProcessResult> run) : RemotePCDiagnostics.Core.Osquery.IProcessLauncher
    {
        public Task<RemotePCDiagnostics.Core.Osquery.ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken) =>
            Task.FromResult(run(fileName, arguments));
    }
}
