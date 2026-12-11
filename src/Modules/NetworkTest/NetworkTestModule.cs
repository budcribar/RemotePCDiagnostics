using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Core.Stress;

/// <summary>On-demand network stability test. Never auto-runs and is excluded from Run All; runs only when the user presses Start.</summary>
public sealed class NetworkTestModule(IPinger pinger, IGatewayResolver gateway, ISpeedTester speed, IAdapterCounters counters, ISensorProvider sensors,
    NetworkTestSettings? settings = null, ILogger? log = null, Func<IStressClock>? clockFactory = null,
    IConnectionCostProvider? connectionCost = null, IWifiLinkRateReader? wifiLinkRate = null) : StressModuleBase<NetworkTestProgress, NetworkTestReport>(log), IStressSuiteModule
{
    public const string ModuleName = ModuleSlugs.NetworkTest;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.NetworkTest;
    public override string DisplayName => "Network stability test";
    protected override LiveProgress? DescribeProgress(NetworkTestProgress p) => new(LiveProgress.OfTotal(p), p.Fraction,
        string.IsNullOrWhiteSpace(p.Step) ? null : [p.Step]);
    string IStressSuiteModule.SuiteName => "Network";

    public NetworkTestOptions? Options { get; set; }

    protected override StressThermalSample? ExtractThermalSample(NetworkTestProgress p) =>
        new(p.Elapsed.TotalSeconds, p.CpuTemperatureC, FanRpm: p.FanRpm);

    protected override StressThermalSeries? DescribeThermalSeries(NetworkTestProgress? p) =>
        new("CPU °C", 98, "Limit (98 °C)", PlannedDurationSeconds: Math.Max(1, (p?.Duration ?? Duration).TotalSeconds));

    protected override Task<NetworkTestReport> RunTestAsync(StressCleanup cleanup, IProgress<NetworkTestProgress> progress, CancellationToken cancellationToken)
    {
        var opts = (Options ?? new NetworkTestOptions()) with { Duration = Duration };
        var test = new NetworkTest(pinger, gateway, speed, counters, sensors, settings, clockFactory?.Invoke(), Logger, cleanup, connectionCost, wifiLinkRate);
        return test.RunAsync(opts, progress, cancellationToken);
    }

    public static DiagnosticStatus ToStatus(NetworkTestOutcome o) => o switch
    {
        NetworkTestOutcome.Stable => DiagnosticStatus.Ok,
        NetworkTestOutcome.SomeLoss or NetworkTestOutcome.StoppedByUser => DiagnosticStatus.Warning,
        _ => DiagnosticStatus.Error,
    };
}
