using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Localization;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>Joins a Wi-Fi network and pings. The network is the one picked, else the one the PC is on, else a saved one.</summary>
public sealed class WifiInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    private string? _pickedSsid;
    private bool _scanned;
    private string? _interfaceId;

    public override string Id => "wifi";
    public override string Slug => ModuleSlugs.WifiConnect;
    public override string Icon => "net";
    public override Type Pane => typeof(WifiPane);

    public WifiConnectReport? Report => Result.Payload as WifiConnectReport;
    public bool CouldNotRun => Report?.RunEnd == RunEnd.CouldNotRun;
    public override InteractiveTestStatus Status => FromResultUnless(CouldNotRun, CoreText.L("Status.NotRun"), L("Interactive.Wifi.SummaryDefault"));

    public IReadOnlyList<WifiNetworkSeen> Networks { get; private set; } = [];
    public bool Scanning { get; private set; }
    /// <summary>The PC's remote session runs over this Wi-Fi, so the test drops it for a while.</summary>
    public bool DropsSession { get; private set; }
    public string Password { get; set; } = "";
    public WifiNetworkSeen? Picked =>
        Networks.FirstOrDefault(n => n.Ssid == _pickedSsid) ?? Networks.FirstOrDefault(n => n.Connected) ?? Networks.FirstOrDefault(n => n.HasProfile);
    public bool NeedsPassword => Picked is { HasProfile: false, CanTypePassword: true } n && n.Security is not (WifiRadio.Open or WifiRadio.Owe);
    public bool NeedsProfile => Picked is { HasProfile: false, CanTypePassword: false };
    public override bool StartDisabled => base.StartDisabled || Picked is null || NeedsProfile || (NeedsPassword && !WifiConnect.IsValidPassphrase(Password));

    private IWifiConnectModule? Module => Page.Module<IWifiConnectModule>(Slug);

    public override Task OpenedAsync() => _scanned ? Task.CompletedTask : ScanAsync();

    public async Task ScanAsync()
    {
        if (Scanning || Module is not { } m) return;
        Scanning = true;
        _scanned = true;
        await Page.RenderAsync();
        try
        {
            var reading = await m.ScanAsync(CancellationToken.None);
            var adapter = reading.Interfaces.FirstOrDefault(i => i.RadioOn);
            _interfaceId = adapter?.Id;
            Networks = adapter?.Networks.Where(n => n.Ssid.Length > 0)
                .OrderByDescending(n => n.Connected).ThenByDescending(n => n.HasProfile).ThenByDescending(n => n.Rssi ?? int.MinValue).ToList() ?? [];
            DropsSession = adapter is { IsConnected: true } && m.DropsSession(adapter.Id);
        }
        catch (Exception) { Networks = []; }
        finally
        {
            Scanning = false;
            await Page.RenderAsync();
        }
    }

    public void Pick(string? ssid)
    {
        _pickedSsid = string.IsNullOrEmpty(ssid) ? null : ssid;
        Password = "";
    }

    protected override Task RunAsync()
    {
        if (Module is { } m)
        {
            m.Settings.InterfaceId = _interfaceId;
            m.Settings.Ssid = Picked?.Ssid;
            m.Settings.Password = Password.Length > 0 ? Password : null;
        }
        Password = "";
        return base.RunAsync();
    }

    protected override Task AfterRunAsync() => Page.Open == this ? ScanAsync() : Task.CompletedTask;
    public override void Cancel() => (Module as OnDemandModuleBase)?.Cancel();
}
