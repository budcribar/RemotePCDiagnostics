using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Localization;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>A wired port, with a network cable or a loopback plug. The port is the one picked, else the first.</summary>
public sealed class EthernetInteractiveTest(InteractiveTestContext page) : InteractiveTest(page)
{
    private string? _picked;
    private bool _loaded;

    public override string Id => "ethernet";
    public override string Slug => ModuleSlugs.EthernetPort;
    public override string Icon => "net";
    public override Type Pane => typeof(EthernetPane);

    public EthernetPortReport? Report => Result.Payload as EthernetPortReport;
    public bool CouldNotRun => Report?.RunEnd == RunEnd.CouldNotRun;
    public override InteractiveTestStatus Status => FromResultUnless(CouldNotRun, CoreText.L("Status.NotRun"), L("Interactive.Ethernet.SummaryDefault"));

    public IReadOnlyList<EthernetPortChoice> Ports { get; private set; } = [];
    public bool Loading { get; private set; }
    public EthernetPortMode Mode { get; set; }
    /// <summary>The PC's remote session runs over the picked port, so unplugging it drops the session.</summary>
    public bool DropsSession { get; private set; }
    public EthernetPortChoice? Picked => Ports.FirstOrDefault(p => p.Name == _picked) ?? Ports.FirstOrDefault();
    public override bool StartDisabled => base.StartDisabled || Picked is null;

    private IEthernetPortModule? Module => Page.Module<IEthernetPortModule>(Slug);

    public override Task OpenedAsync() => _loaded ? Task.CompletedTask : LoadPortsAsync();

    public async Task LoadPortsAsync()
    {
        if (Page.Closed || Loading || Module is not { } m) return;
        Loading = true;
        _loaded = true;
        await Page.RenderAsync();
        try
        {
            Ports = await m.ListPortsAsync(CancellationToken.None);
            CheckSession(m);
        }
        catch (Exception) { Ports = []; }
        finally
        {
            Loading = false;
            await Page.RenderAsync();
        }
    }

    public void Pick(string? name)
    {
        _picked = string.IsNullOrEmpty(name) ? null : name;
        CheckSession(Module);
    }

    private void CheckSession(IEthernetPortModule? m) => DropsSession = Picked is { Connected: true } p && m?.DropsSession(p.Name) == true;

    protected override async Task RunAsync()
    {
        if (!_loaded) await LoadPortsAsync();
        if (Page.Closed) return;
        if (Module is { } m)
        {
            m.Settings.Adapter = Picked?.Name;
            m.Settings.Mode = Mode;
        }
        await base.RunAsync();
    }

    protected override Task AfterRunAsync() => Page.Open == this ? LoadPortsAsync() : Task.CompletedTask;
    public override void Cancel() => (Module as OnDemandModuleBase)?.Cancel();
}
