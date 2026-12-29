using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Workflow;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// App-side bridge to the Agent's <see cref="AwakeCoordinator"/> (over <see cref="IElevatedCommandBridge"/>), with an
/// in-process <see cref="AwakeCoordinator"/> fallback when no Agent is connected (standalone / Store edition).
/// Syncs leases for active checks, stress tests, benchmarks (display on), workflows, fixes/driver installs, interactive tests
/// (display on), and unattended remote sessions, while excluding sleep/battery-drain/memory-test/restart flows.
/// </summary>
public sealed class AppKeepAwakeService : IDisposable
{
    public const string UnattendedWorkId = "host:unattended-session";

    private readonly Func<IElevatedCommandBridge?> _bridge;
    private readonly AwakeCoordinator _fallback;
    private readonly Action<string>? _log;
    private readonly object _gate = new();
    private readonly Dictionary<string, AwakeLeaseRequest> _desired = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer? _pollTimer;
    private KeepAwakeSnapshot _current = new(false, false, [], null, null, null);
    private bool _usingAgent;
    private bool _disposed;

    public event Action? Changed;

    public AppKeepAwakeService(
        Func<IElevatedCommandBridge?>? bridge = null,
        AwakeCoordinator? fallbackCoordinator = null,
        Action<string>? log = null,
        bool startBackgroundPoll = true)
    {
        _bridge = bridge ?? (() => null);
        _log = log;
        _fallback = fallbackCoordinator ?? new AwakeCoordinator(log: log, startBackgroundTimer: startBackgroundPoll);
        _fallback.Changed += snap =>
        {
            bool usingAgent;
            lock (_gate) usingAgent = _usingAgent;
            if (!usingAgent)
                UpdateCurrent(snap);
        };
        if (startBackgroundPoll)
            _pollTimer = new Timer(_ => _ = RefreshStatusAsync(), null, TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));
    }

    public KeepAwakeSnapshot Current { get { lock (_gate) return _current; } }

    /// <summary>Holds or releases the keep-awake lease for an unattended remote session.</summary>
    public bool SetUnattendedSession(bool hold)
    {
        if (hold)
        {
            var req = new AwakeLeaseRequest(
                WorkId: UnattendedWorkId,
                Kind: AwakeWorkKinds.UnattendedSession,
                Reason: "an unattended remote session is running",
                NeedsDisplay: false,
                ExpectedMaxSeconds: (int)AwakePolicy.UnattendedSessionCap.TotalSeconds,
                OwnerPid: Environment.ProcessId);
            return SetLease(req);
        }
        return ReleaseLease(UnattendedWorkId);
    }

    /// <summary>Holds a manual lease (for example, an interactive display/keyboard/pointer/touch test).</summary>
    public bool BeginLease(string workId, string kind, string reason, bool needsDisplay, TimeSpan? expectedMax = null)
    {
        var cap = expectedMax ?? AwakePolicy.SafetyCapFor(kind);
        return SetLease(new AwakeLeaseRequest(
            WorkId: workId,
            Kind: kind,
            Reason: reason,
            NeedsDisplay: needsDisplay,
            ExpectedMaxSeconds: (int)Math.Max(1, cap.TotalSeconds),
            OwnerPid: Environment.ProcessId));
    }

    /// <summary>Releases a previously acquired lease by <paramref name="workId"/>.</summary>
    public bool EndLease(string workId) => ReleaseLease(workId);

    /// <summary>Computes desired <c>app:*</c> leases from the live <see cref="AgentExports.ActivitySnapshot"/> and reconciles them.</summary>
    public void SyncFromActivity(AgentExports.ActivitySnapshot snap)
    {
        var next = BuildActivityLeases(snap);
        List<AwakeLeaseRequest> toAcquire = [];
        List<string> toRelease = [];

        lock (_gate)
        {
            if (_disposed) return;

            foreach (var existingId in _desired.Keys.Where(k => k.StartsWith("app:", StringComparison.OrdinalIgnoreCase)).ToList())
            {
                if (!next.ContainsKey(existingId))
                {
                    _desired.Remove(existingId);
                    toRelease.Add(existingId);
                }
            }

            foreach (var (id, req) in next)
            {
                if (!_desired.TryGetValue(id, out var prev) || prev != req)
                {
                    _desired[id] = req;
                    toAcquire.Add(req);
                }
            }
        }

        foreach (var id in toRelease)
            ApplyRelease(id);
        foreach (var req in toAcquire)
            ApplyAcquire(req);
    }

    /// <summary>Builds the exact set of active work leases for a given <see cref="AgentExports.ActivitySnapshot"/> (unit-testable).</summary>
    public static Dictionary<string, AwakeLeaseRequest> BuildActivityLeases(AgentExports.ActivitySnapshot snap)
    {
        var leases = new Dictionary<string, AwakeLeaseRequest>(StringComparer.OrdinalIgnoreCase);
        var pid = Environment.ProcessId;

        foreach (var check in snap.RunningChecks)
        {
            if (check.BackgroundAutoRun || AwakePolicy.IsExcludedModule(check.Id))
                continue;
            var isStress = AwakePolicy.IsStressModule(check.Id);
            var needsDisplay = AwakePolicy.NeedsDisplayForModule(check.Id);
            var kind = isStress ? AwakeWorkKinds.Stress : needsDisplay ? AwakeWorkKinds.Interactive : AwakeWorkKinds.Check;
            var label = string.IsNullOrWhiteSpace(check.Title) ? check.Id : check.Title;
            var reason = isStress ? $"running stress test ({label})" : $"running {label} check";
            var cap = AwakePolicy.SafetyCapFor(kind);
            leases[$"app:check:{check.Id}"] = new AwakeLeaseRequest($"app:check:{check.Id}", kind, reason, needsDisplay, (int)cap.TotalSeconds, pid);
        }

        if (snap.StressSuite is { Finished: false } ss)
        {
            var perTestMinutes = ss.Mode == StressSuiteMode.Extended ? 5 : 1;
            var totalDuration = TimeSpan.FromMinutes(Math.Max(10, Math.Max(1, ss.Total) * perTestMinutes));
            var cap = AwakePolicy.SafetyCapFor(AwakeWorkKinds.Stress, totalDuration);
            leases["app:stress-suite"] = new AwakeLeaseRequest(
                "app:stress-suite",
                AwakeWorkKinds.Stress,
                $"running stress tests ({ss.Mode.ToString().ToLowerInvariant()})",
                NeedsDisplay: false,
                ExpectedMaxSeconds: (int)cap.TotalSeconds,
                OwnerPid: pid);
        }

        if (snap.BenchmarkRunning is not null || snap.BenchmarkSettling)
        {
            var cap = AwakePolicy.SafetyCapFor(AwakeWorkKinds.Benchmark);
            leases["app:benchmark"] = new AwakeLeaseRequest(
                "app:benchmark",
                AwakeWorkKinds.Benchmark,
                "running performance benchmark",
                NeedsDisplay: true,
                ExpectedMaxSeconds: (int)cap.TotalSeconds,
                OwnerPid: pid);
        }

        if (snap.Workflow is { Busy: true } wf
            && wf.Stage is not (WorkflowStage.RestartBefore or WorkflowStage.RestartAfter)
            && WorkflowState.IsActiveStage(wf.Stage))
        {
            var cap = AwakePolicy.SafetyCapFor(AwakeWorkKinds.Workflow);
            leases["app:workflow"] = new AwakeLeaseRequest(
                "app:workflow",
                AwakeWorkKinds.Workflow,
                $"running service workflow ({wf.Stage})",
                NeedsDisplay: false,
                ExpectedMaxSeconds: (int)cap.TotalSeconds,
                OwnerPid: pid);
        }

        if (snap.Fix is { } fix && !AwakePolicy.IsExcludedFix(fix.Action.Kind))
        {
            var isDriver = AwakePolicy.IsDriverFix(fix.Action.Kind);
            var kind = isDriver ? AwakeWorkKinds.DriverInstall : AwakeWorkKinds.Fix;
            var reason = !string.IsNullOrWhiteSpace(fix.Title)
                ? fix.Title.Trim()
                : isDriver ? "installing driver updates" : $"running fix ({fix.Action.Kind})";
            var cap = AwakePolicy.SafetyCapFor(kind);
            leases[$"app:fix:{fix.Action.Kind}"] = new AwakeLeaseRequest(
                $"app:fix:{fix.Action.Kind}",
                kind,
                reason,
                NeedsDisplay: false,
                ExpectedMaxSeconds: (int)cap.TotalSeconds,
                OwnerPid: pid);
        }

        return leases;
    }

    public async Task RefreshStatusAsync(CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (_disposed) return;
        }
        var bridge = TryGetBridge();
        if (bridge is { IsConnected: true })
        {
            try
            {
                var snap = await bridge.GetAwakeStatusAsync(ct).ConfigureAwait(false);
                if (snap is not null)
                {
                    List<AwakeLeaseRequest>? allDesired = null;
                    lock (_gate)
                    {
                        if (_disposed) return;
                        if (!_usingAgent)
                        {
                            _usingAgent = true;
                            allDesired = [.. _desired.Values];
                        }
                    }
                    if (allDesired is not null)
                    {
                        // Re-sync all desired leases onto the Agent and release fallback leases.
                        foreach (var l in allDesired)
                        {
                            _fallback.Release(l.WorkId);
                            snap = await bridge.AcquireAwakeLeaseAsync(l, ct).ConfigureAwait(false) ?? snap;
                        }
                    }
                    UpdateCurrent(snap);
                    return;
                }
            }
            catch { }
        }

        List<AwakeLeaseRequest>? fallbackDesired = null;
        lock (_gate)
        {
            if (_disposed) return;
            if (_usingAgent)
            {
                _usingAgent = false;
                fallbackDesired = [.. _desired.Values];
            }
        }
        if (fallbackDesired is not null)
        {
            foreach (var l in fallbackDesired)
                _fallback.Acquire(l);
        }
        UpdateCurrent(_fallback.Evaluate());
    }

    public void Dispose()
    {
        List<string> activeIds;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            activeIds = [.. _desired.Keys];
            _desired.Clear();
        }
        try { _pollTimer?.Dispose(); } catch { }
        if (activeIds.Count > 0 && TryGetBridge() is { IsConnected: true } bridge)
        {
            foreach (var id in activeIds)
            {
                try { _ = bridge.ReleaseAwakeLeaseAsync(id); } catch { }
            }
        }
        _fallback.Dispose();
    }

    private IElevatedCommandBridge? TryGetBridge()
    {
        try { return _bridge(); }
        catch { return null; }
    }

    private bool SetLease(AwakeLeaseRequest request)
    {
        bool changed;
        lock (_gate)
        {
            if (_disposed) return false;
            changed = !_desired.TryGetValue(request.WorkId, out var prev) || prev != request;
            _desired[request.WorkId] = request;
        }
        if (changed)
            ApplyAcquire(request);
        return changed;
    }

    private bool ReleaseLease(string workId)
    {
        bool removed;
        lock (_gate)
        {
            if (_disposed) return false;
            removed = _desired.Remove(workId);
        }
        if (removed)
            ApplyRelease(workId);
        return removed;
    }

    private void ApplyAcquire(AwakeLeaseRequest request)
    {
        var bridge = TryGetBridge();
        if (bridge is { IsConnected: true })
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    var snap = await bridge.AcquireAwakeLeaseAsync(request).ConfigureAwait(false);
                    if (snap is not null)
                    {
                        lock (_gate)
                        {
                            if (_disposed) return;
                            _usingAgent = true;
                        }
                        _fallback.Release(request.WorkId);
                        UpdateCurrent(snap);
                        return;
                    }
                }
                catch (Exception ex) { _log?.Invoke($"[keep-awake] Agent lease acquire failed: {ex.Message}"); }
                lock (_gate)
                {
                    if (_disposed) return;
                    _usingAgent = false;
                }
                UpdateCurrent(_fallback.Acquire(request));
            });
            return;
        }
        lock (_gate)
        {
            if (_disposed) return;
            _usingAgent = false;
        }
        UpdateCurrent(_fallback.Acquire(request));
    }

    private void ApplyRelease(string workId)
    {
        var bridge = TryGetBridge();
        if (bridge is { IsConnected: true })
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    var snap = await bridge.ReleaseAwakeLeaseAsync(workId).ConfigureAwait(false);
                    if (snap is not null)
                    {
                        _fallback.Release(workId);
                        UpdateCurrent(snap);
                        return;
                    }
                }
                catch { }
                UpdateCurrent(_fallback.Release(workId));
            });
            return;
        }
        UpdateCurrent(_fallback.Release(workId));
    }

    private void UpdateCurrent(KeepAwakeSnapshot snap)
    {
        bool changed;
        lock (_gate)
        {
            changed = _current.Held != snap.Held
                || _current.Display != snap.Display
                || !string.Equals(_current.ReleasedBecause, snap.ReleasedBecause, StringComparison.Ordinal)
                || !_current.Reasons.SequenceEqual(snap.Reasons, StringComparer.OrdinalIgnoreCase);
            _current = snap;
        }
        if (changed)
        {
            try { Changed?.Invoke(); } catch { }
        }
    }
}
