namespace RemotePCDiagnostics.Core;

/// <summary>
/// Launch-time background run of checks (host side). Off by default: the app runs no checks until someone (the person, a remote
/// user or an AI agent) asks, so opening it, or a session starting at a quiet time, doesn't load the PC with scans nobody asked for.
/// Turn it on with REMOTEPC_AUTORUN=1 (development and demos).
/// </summary>
public static class AutoRun
{
    public const string EnvironmentVariable = "REMOTEPC_AUTORUN";

    public static bool IsEnabled(Func<string, string?> getEnv)
    {
        var v = getEnv(EnvironmentVariable)?.Trim();
        return v is "1" || string.Equals(v, "true", StringComparison.OrdinalIgnoreCase) || string.Equals(v, "on", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Starts the named modules in the background if enabled; returns the started tasks (empty when disabled). Never throws.</summary>
    public static IReadOnlyList<Task<DiagnosticResult>> Start(DiagnosticsService service, Func<string, string?> getEnv, ILogger? log, params string[] moduleNames)
    {
        if (!IsEnabled(getEnv)) { log.Info("Auto-run is off (" + EnvironmentVariable + "=1 turns it on)"); return []; }
        var tasks = new List<Task<DiagnosticResult>>();
        foreach (var name in moduleNames)
        {
            // Not service.Modules: that hides detectable modules (Drive health) until detection finishes, which is usually after launch.
            if (!service.CanRun(name)) continue;
            log.Info($"Auto-run: starting {name}");
            var t = service.RunAsync(name, isBackgroundAutoRun: true);
            _ = t.ContinueWith(r => log.Info($"Auto-run: {name} finished: {(r.IsCompletedSuccessfully ? r.Result.Status.ToString() : r.Exception?.GetBaseException().Message)}"), TaskScheduler.Default);
            tasks.Add(t);
        }
        return tasks;
    }

    /// <summary>
    /// True when the launch-time hardware inventory auto-read should run right away. A <c>--no-window</c> remote session has no
    /// visible Dashboard header until the person opens the window or a remote browser connects, so deferring it avoids competing
    /// with incoming typed MCP checks right after cold start.
    /// </summary>
    public static bool ShouldReadHardwareOnLaunch(bool startsHidden) => !startsHidden;

    /// <summary>
    /// True when the hardware inventory should be read (a failed one again) as the Agent connects: a window or browser shows it, or
    /// someone ran the check in this session, perhaps before the Agent was there. A result restored from the last app session wasn't
    /// asked for in this one.
    /// </summary>
    public static bool ShouldReadHardwareOnAgentConnect(bool uiVisibleOrConnected, ResultStore store) =>
        uiVisibleOrConnected || (store.Get(ModuleSlugs.Osquery).Status != DiagnosticStatus.NotRun && !store.IsRestored(ModuleSlugs.Osquery));

    /// <summary>
    /// Reads the hardware inventory (<see cref="ModuleSlugs.Osquery"/>) in the background, whatever <see cref="EnvironmentVariable"/> says:
    /// the Dashboard header (model, processor, memory) shows it, so it is read when the app starts, when the Agent connects and when a page
    /// that shows it opens, not only when someone runs the checks.
    /// </summary>
    /// <remarks>
    /// The Setup edition reads hardware through the Agent, so a read before the Agent's pipe is up fails at once ("Couldn't read hardware
    /// details", Bud, Nov 28 on BUDSLAPTOP). When <paramref name="agentConnected"/> says the Agent isn't connected yet and
    /// <paramref name="noAgent"/> doesn't say this PC has none, it waits up to <paramref name="agentWait"/> for it first.
    /// It joins a read already running rather than starting another, so a caller can wait for it before its own reads (the sensors).
    /// It starts nothing when the inventory already has a result, unless <paramref name="rereadFailed"/> and that result failed.
    /// Returns the result, or null when nothing was read. Never throws.
    /// </remarks>
    public static async Task<DiagnosticResult?> ReadHardwareInventoryAsync(
        DiagnosticsService service,
        ResultStore store,
        ILogger? log,
        Func<bool>? agentConnected = null,
        Func<bool>? noAgent = null,
        TimeSpan agentWait = default,
        bool rereadFailed = false,
        CancellationToken ct = default)
    {
        const string name = ModuleSlugs.Osquery;
        try
        {
            if (!service.CanRun(name)) return null;
            if (agentConnected is not null && !agentConnected() && noAgent?.Invoke() != true && agentWait > TimeSpan.Zero)
            {
                var waitUntil = DateTimeOffset.UtcNow + agentWait;
                while (!agentConnected() && noAgent?.Invoke() != true && DateTimeOffset.UtcNow < waitUntil)
                    await Task.Delay(250, ct).ConfigureAwait(false);
                if (!agentConnected()) log.Info("Hardware inventory: the Agent hasn't connected, reading without it");
            }
            var status = store.Get(name).Status;
            // A result loaded from the last app session (last-results.json) is shown meanwhile, but this session still reads the hardware.
            var needed = status == DiagnosticStatus.NotRun || store.IsRestored(name)
                || (rereadFailed && status is DiagnosticStatus.Error or DiagnosticStatus.Warning);
            if (!needed && !service.IsRunning(name)) return null;
            if (!service.IsRunning(name)) log.Info("Reading the hardware inventory for the Dashboard header");
            // Joins the run in flight, if any; marked background so an update doesn't wait on it.
            var result = await service.RunAsync(name, ct: ct, isBackgroundAutoRun: true).ConfigureAwait(false);
            log.Info($"Hardware inventory finished: {result.Status}");
            return result;
        }
        catch (OperationCanceledException) { return null; }
        catch (Exception ex)
        {
            log.Info($"Hardware inventory could not be read: {ex.Message}");
            return null;
        }
    }

    /// <summary>
    /// Starts all enabled read-only checks (<see cref="IDiagnosticModule.IncludeInRunAll"/>) in the background, prioritizing
    /// <see cref="ModuleSlugs.Osquery"/> and <see cref="Sensors.LibreHardwareMonitorModule.ModuleName"/> first and throttling
    /// concurrency so older PCs stay responsive. When <paramref name="slowChecksDelay"/> is set, the remaining (longer) system
    /// checks wait for that grace window after launch so immediate RPCD updates are not competing with WUA/WMI/BIOS scans.
    /// Respects <see cref="EnvironmentVariable"/> and the PC's ticked tests (<see cref="Checks.TestSettingsService"/>).
    /// </summary>
    public static Task StartEnabledChecksAsync(
        DiagnosticsService service,
        Checks.TestSettingsService? settings,
        Func<string, string?> getEnv,
        ILogger? log,
        int maxConcurrency = 3,
        TimeSpan? slowChecksDelay = null,
        CancellationToken ct = default)
    {
        if (!IsEnabled(getEnv))
        {
            log.Info("Auto-run is off (" + EnvironmentVariable + "=1 turns it on)");
            return Task.CompletedTask;
        }

        bool IsOn(string name) => settings?.IsEnabled(name) ?? true;
        var order = settings?.Settings.Order ?? [];
        var priorityNames = new[] { ModuleSlugs.Osquery, Sensors.LibreHardwareMonitorModule.ModuleName };
        var enabledOrdered = Checks.CheckEnableRules.ApplyOrder(
            service.Modules.Where(m => m.IncludeInRunAll && IsOn(m.Name)).Select(m => m.Name),
            id => id,
            order);

        var fastQueue = new List<string>();
        var restQueue = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in priorityNames)
            if (IsOn(p) && service.CanRun(p) && seen.Add(p))
                fastQueue.Add(p);
        foreach (var name in enabledOrdered)
            if (service.CanRun(name) && seen.Add(name))
                restQueue.Add(name);

        if (fastQueue.Count == 0 && restQueue.Count == 0) return Task.CompletedTask;

        var limit = Math.Max(1, maxConcurrency);
        return Task.Run(async () =>
        {
            using var gate = new SemaphoreSlim(limit, limit);

            async Task RunBatchAsync(IReadOnlyList<string> batch)
            {
                if (batch.Count == 0) return;
                var tasks = batch.Select(async name =>
                {
                    await gate.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        if (ct.IsCancellationRequested) return;
                        if (settings is not null && !settings.IsEnabled(name)) return;
                        log.Info($"Auto-run: starting {name}");
                        var result = await service.RunAsync(name, ct: ct, isBackgroundAutoRun: true).ConfigureAwait(false);
                        log.Info($"Auto-run: {name} finished: {result.Status}");
                    }
                    catch (OperationCanceledException) { }
                    catch (Exception ex) { log.Info($"Auto-run: {name} failed: {ex.Message}"); }
                    finally { gate.Release(); }
                }).ToList();
                await Task.WhenAll(tasks).ConfigureAwait(false);
            }

            if (slowChecksDelay is { } delay && delay > TimeSpan.Zero && restQueue.Count > 0)
            {
                await RunBatchAsync(fastQueue).ConfigureAwait(false);
                try { await Task.Delay(delay, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                await RunBatchAsync(restQueue).ConfigureAwait(false);
            }
            else
            {
                var all = new List<string>(fastQueue.Count + restQueue.Count);
                all.AddRange(fastQueue);
                all.AddRange(restQueue);
                await RunBatchAsync(all).ConfigureAwait(false);
            }
        }, ct);
    }
}
