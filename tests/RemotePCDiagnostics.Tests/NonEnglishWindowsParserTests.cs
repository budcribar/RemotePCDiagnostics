using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Modules.WindowsMaintenance;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public sealed class NonEnglishWindowsParserTests
{
    [Fact]
    public void ParseNetshWlan_ParsesGermanConnectedInterfaceAndCommaRates()
    {
        const string german = """
            Es ist 1 Schnittstelle auf dem System vorhanden:

                Name                   : WLAN
                Beschreibung           : Intel(R) Wi-Fi 6E AX211 160MHz
                Zustand                : Verbunden
                SSID                   : MeinNetz
                Funktyp                : 802.11ax
                Band                   : 2,4 GHz
                Kanal                  : 6
                Empfangsrate (MBit/s)  : 866,7
                Übertragungsrate (MBit/s) : 780,0
                Signal                 : 84%
            """;

        var info = WifiConfigModule.ParseNetshWlan(german);
        Assert.NotNull(info);
        Assert.True(info.Connected);
        Assert.Equal("MeinNetz", info.Ssid);
        Assert.Equal("6", info.Channel);
        Assert.Equal(84, info.SignalPercent);
        Assert.True(WifiConfigModule.Is24Ghz(info));
        Assert.Equal(866.7, WifiConfigModule.ParseLinkRateMbps(info.ReceiveRateMbps));
        Assert.Equal(780.0, WifiConfigModule.MinLinkRateMbps(info.ReceiveRateMbps, info.TransmitRateMbps));
    }

    [Fact]
    public void ParseNetshDriversSupports5Or6Ghz_ParsesGermanOutput()
    {
        const string german = """
            Unterstützte Funktypen : 802.11b 802.11g 802.11n 802.11a 802.11ac 802.11ax
            """;
        Assert.True(WifiConfigModule.ParseNetshDriversSupports5Or6Ghz(german));
    }

    [Fact]
    public void SleepWakeParsers_ParseGermanPowerCfgOutputs()
    {
        const string powercfgA = """
            Die folgenden Standbymodusfunktionen sind auf diesem System verfügbar:
                Standby (S0 Niedriger Energiestand) Netzwerk verbunden
                Ruhezustand

            Die folgenden Standbymodusfunktionen sind auf diesem System nicht verfügbar:
                Standby (S3)
                    Die Systemfirmware unterstützt diesen Standbystatus nicht.
            """;

        var states = SleepWakeParsers.ParseSleepStates(powercfgA);
        Assert.NotNull(states);
        Assert.True(states.ModernStandby);
        Assert.True(states.Hibernate);
        Assert.True(states.AnyStandby);
        Assert.Single(states.Unavailable);

        const string lastWake = """
            Aktivierungsverlaufsanzahl - 1
            Aktivierungsverlauf [0]
              Aktivierungsquellenanzahl - 1
              Aktivierungsquelle [0]
                Typ: Gerät
                Instanzpfad: PCI\VEN_8086&DEV_1234
                Anzeigename: USB-Maus
            """;
        var wakes = SleepWakeParsers.ParseLastWake(lastWake);
        Assert.Single(wakes);
        Assert.Equal("USB-Maus", wakes[0].Name);

        const string requests = """
            ANZEIGE:
            [PROCESS] \Device\HarddiskVolume3\app.exe
            Video wird wiedergegeben.

            AUSFÜHRUNG:
            Keine.
            """;
        var reqs = SleepWakeParsers.ParseRequests(requests);
        Assert.NotNull(reqs);
        Assert.Single(reqs);
        Assert.Equal("DISPLAY", reqs[0].Category);
        Assert.True(reqs[0].BlocksSleep);
    }

    [Fact]
    public void DeviceWake_IgnoresGermanKeineAndProtectsVerbundgeraet()
    {
        Assert.Empty(DeviceWake.ParseArmed("KEINE\r\n"));
        Assert.Empty(DeviceWake.ParseArmed("\r\nKEIN\r\n\r\n"));
        Assert.True(DeviceWake.IsProtectedBusOrHub("USB-Verbundgerät"));
        Assert.False(DeviceWake.CanDisableWake("USB-Verbundgerät"));
    }

    [Fact]
    public void W32tmParsers_HandleGermanKeysAndCommaDecimals()
    {
        const string german = """
            Sprungindikator: 0(keine Warnung)
            Quelle: time.windows.com,0x9
            Letzte erfolgreiche Synchronisierungszeit: 27.12.2026 12:00:00
            Phasenabweichung: -0,0123456s
            """;

        Assert.Contains("-0.012 seconds", SupportDiagnostics.DescribeClock(german));

        var maint = WindowsMaintenanceModule.ParseW32tmOutput(german);
        Assert.NotNull(maint);
        Assert.False(maint.Unsynchronized);
        Assert.Equal("time.windows.com,0x9", maint.Source);

        var sec = WmiSecurityEssentialsSource.ParseW32tmStatus(german);
        Assert.NotNull(sec);
        Assert.True(sec.Synchronized);
        Assert.NotNull(sec.PhaseOffsetSeconds);
        Assert.True(Math.Abs(sec.PhaseOffsetSeconds.Value - (-0.0123456)) < 0.0001);
    }

    [Fact]
    public void ParsePnpUtilEnumDrivers_ParsesGermanOutput()
    {
        const string german = """
            Microsoft-PnP-Hilfsprogramm

            Veröffentlichter Name:     oem12.inf
            Originalname:              qcom.inf
            Anbietername:              Qualcomm
            Klassenname:               System
            Treiberversion:            11/10/2026 1.2.3.4
            Signaturgebername:         Microsoft Windows Hardware Compatibility Publisher
            """;

        var entries = WindowsDiagnosticsQueryCommands.ParsePnpUtilEnumDrivers(german);
        Assert.Single(entries);
        Assert.Equal("oem12.inf", entries[0]["publishedName"]?.GetValue<string>());
        Assert.Equal("Qualcomm", entries[0]["provider"]?.GetValue<string>());
        Assert.Equal("1.2.3.4", entries[0]["driverVersion"]?.GetValue<string>());
    }

    [Fact]
    public void PowerPlanNames_RecognizesGuidAndGermanName()
    {
        Assert.True(PowerPlanNames.IsPowerSaver("Energiesparmodus"));
        Assert.True(PowerPlanNames.IsPowerSaver("a1841308-3541-4fab-bc81-f71556f20b4a"));
        Assert.False(PowerPlanNames.IsPowerSaver("Ausbalanciert"));
    }

    [Fact]
    public void ParseFsutilDevDriveQuery_ParsesGermanOutput()
    {
        var st = DeveloperToolchainDetector.ParseFsutilDevDriveQuery(0, "D: ist ein Entwicklervolume.\r\nLeistungsmodus: vertrauenswürdig", isWindows11Capable: true);
        Assert.True(st.IsDevDrive);
        Assert.True(st.DefenderPerformanceModeActive);
    }
}
