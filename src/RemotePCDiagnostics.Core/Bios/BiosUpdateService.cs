namespace RemotePCDiagnostics.Core.Bios;

/// <summary>
/// Vendor-independent BIOS update orchestrator. Discovers all registered <see cref="IBiosUpdateProvider"/> implementations,
/// resolves the highest-priority matching provider for the local PC, and enforces approval and safety gates before installation.
/// </summary>
public sealed class BiosUpdateService : IBiosUpdateService
{
    /// <summary>In-memory TTL for successful catalog/WUA lookups (<see cref="BiosCheckStatus.UpToDate"/>, <see cref="BiosCheckStatus.UpdateAvailable"/>, <see cref="BiosCheckStatus.UnsupportedHardware"/>).</summary>
    public static readonly TimeSpan SuccessCacheTtl = TimeSpan.FromHours(12);

    /// <summary>Short TTL for transient catalog/WUA failures (<see cref="BiosCheckStatus.Offline"/>, <see cref="BiosCheckStatus.Failed"/>, <see cref="BiosCheckStatus.ProviderUnavailable"/>).</summary>
    public static readonly TimeSpan TransientErrorCacheTtl = TimeSpan.FromMinutes(1);

    private readonly IBiosSystemProbe _systemProbe;
    private readonly IBiosInstallSafetyProbe _safetyProbe;
    private readonly ILogger? _log;
    private readonly TimeProvider _timeProvider;
    private readonly Lock _cacheGate = new();
    private readonly Dictionary<LookupCacheKey, LookupCacheEntry> _lookupCache = new();
    private readonly Dictionary<LookupCacheKey, Task<LookupCacheEntry>> _inFlightLookups = new();

    public BiosUpdateService(
        IBiosSystemProbe systemProbe,
        IBiosInstallSafetyProbe safetyProbe,
        IEnumerable<IBiosUpdateProvider> providers,
        ILogger? log = null,
        TimeProvider? timeProvider = null)
    {
        _systemProbe = systemProbe ?? throw new ArgumentNullException(nameof(systemProbe));
        _safetyProbe = safetyProbe ?? throw new ArgumentNullException(nameof(safetyProbe));
        _log = log;
        _timeProvider = timeProvider ?? TimeProvider.System;
        Providers = (providers ?? [])
            .OrderByDescending(p => p.Priority)
            .ThenBy(p => p.VendorId, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>Clears any memoized vendor catalog / Windows Update lookup outcomes in this process.</summary>
    public void ClearCache()
    {
        lock (_cacheGate)
            _lookupCache.Clear();
    }

    public IReadOnlyList<IBiosUpdateProvider> Providers { get; }

    public IBiosUpdateProvider? ResolveProvider(BiosSystemIdentity system)
    {
        ArgumentNullException.ThrowIfNull(system);
        foreach (var provider in Providers)
        {
            if (SafeCanHandle(provider, system))
                return provider;
        }
        return null;
    }

    private bool SafeCanHandle(IBiosUpdateProvider provider, BiosSystemIdentity system)
    {
        try
        {
            return provider.CanHandle(system);
        }
        catch (Exception ex)
        {
            _log?.Warn($"BIOS provider '{provider.VendorId}' threw in CanHandle: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// The provider that installs <paramref name="request"/>: the one that found the target (<see cref="BiosLatestInfo.ProviderId"/>)
    /// when it handles this PC, else this PC's own provider (which then checks the target against its own URL allowlist).
    /// The safety check and the install both use this, so they always agree on the provider's capabilities.
    /// </summary>
    private IBiosUpdateProvider? SelectInstallProvider(BiosInstallRequest request)
    {
        var resolved = ResolveProvider(request.System);
        var wanted = request.Target.ProviderId;
        if (resolved is null || string.IsNullOrWhiteSpace(wanted) || string.Equals(wanted, resolved.VendorId, StringComparison.OrdinalIgnoreCase))
            return resolved;

        return Providers.FirstOrDefault(p =>
            string.Equals(p.VendorId, wanted, StringComparison.OrdinalIgnoreCase) && SafeCanHandle(p, request.System)) ?? resolved;
    }

    public async Task<BiosCurrentInfo> GetCurrentVersionAsync(CancellationToken ct = default)
    {
        var system = await _systemProbe.ProbeAsync(ct).ConfigureAwait(false);
        var provider = ResolveProvider(system);
        if (provider is null)
            return system.CurrentBios;

        try
        {
            return await provider.GetCurrentVersionAsync(system, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _log?.Warn($"BIOS provider '{provider.VendorId}' failed to read current version; falling back to SMBIOS: {ex.Message}");
            return system.CurrentBios with { ProviderId = provider.VendorId };
        }
    }

    public Task<BiosUpdateCheckOutcome> CheckForUpdateAsync(CancellationToken ct = default) =>
        CheckForUpdateAsync(forceRefresh: false, ct);

    public async Task<BiosUpdateCheckOutcome> CheckForUpdateAsync(bool forceRefresh, CancellationToken ct = default)
    {
        var system = await _systemProbe.ProbeAsync(ct).ConfigureAwait(false);
        var provider = ResolveProvider(system);
        if (provider is null)
        {
            var maker = string.IsNullOrWhiteSpace(system.Manufacturer) ? "this manufacturer" : system.Manufacturer;
            return new BiosUpdateCheckOutcome(
                system,
                system.CurrentBios,
                BiosLatestInfo.Unsupported("none", $"No BIOS update provider is registered for {maker}."),
                ProviderId: null,
                ProviderDisplayName: null);
        }

        BiosCurrentInfo current;
        try
        {
            current = await provider.GetCurrentVersionAsync(system, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _log?.Warn($"BIOS provider '{provider.VendorId}' failed to read current version; using SMBIOS: {ex.Message}");
            current = system.CurrentBios with { ProviderId = provider.VendorId };
        }

        if (!provider.Capabilities.CanCheckLatest)
        {
            return new BiosUpdateCheckOutcome(
                system,
                current,
                BiosLatestInfo.Unsupported(provider.VendorId, $"{provider.DisplayName} BIOS provider does not support checking for latest versions."),
                provider.VendorId,
                provider.DisplayName);
        }

        var key = LookupCacheKey.Create(provider.VendorId, system, current);
        if (forceRefresh)
        {
            var fresh = await FetchLatestEntryAsync(system, current, provider, ct).ConfigureAwait(false);
            lock (_cacheGate)
                _lookupCache[key] = fresh;
            return fresh.ToOutcome(system);
        }

        while (true)
        {
            Task<LookupCacheEntry> shared;
            TaskCompletionSource<LookupCacheEntry>? ownerTcs = null;
            var now = _timeProvider.GetUtcNow();
            lock (_cacheGate)
            {
                if (_lookupCache.TryGetValue(key, out var cached) && now < cached.ExpiresUtc)
                    return cached.ToOutcome(system);

                if (_inFlightLookups.TryGetValue(key, out var existing))
                {
                    shared = existing;
                }
                else
                {
                    ownerTcs = new TaskCompletionSource<LookupCacheEntry>(TaskCreationOptions.RunContinuationsAsynchronously);
                    shared = ownerTcs.Task;
                    _inFlightLookups[key] = shared;
                }
            }

            if (ownerTcs is not null)
            {
                try
                {
                    var entry = await FetchLatestEntryAsync(system, current, provider, ct).ConfigureAwait(false);
                    lock (_cacheGate)
                    {
                        _lookupCache[key] = entry;
                        _inFlightLookups.Remove(key);
                    }
                    ownerTcs.TrySetResult(entry);
                    return entry.ToOutcome(system);
                }
                catch (OperationCanceledException ex)
                {
                    lock (_cacheGate)
                        _inFlightLookups.Remove(key);
                    ownerTcs.TrySetCanceled(ex.CancellationToken);
                    throw;
                }
                catch (Exception ex)
                {
                    lock (_cacheGate)
                        _inFlightLookups.Remove(key);
                    ownerTcs.TrySetException(ex);
                    throw;
                }
            }

            try
            {
                var joined = await shared.WaitAsync(ct).ConfigureAwait(false);
                return joined.ToOutcome(system);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // The first caller cancelled its lookup; loop to try again for this caller.
            }
        }
    }

    private async Task<LookupCacheEntry> FetchLatestEntryAsync(
        BiosSystemIdentity system,
        BiosCurrentInfo current,
        IBiosUpdateProvider provider,
        CancellationToken ct)
    {
        BiosUpdateCheckOutcome outcome;
        try
        {
            var latest = await provider.GetLatestVersionAsync(system, current, ct).ConfigureAwait(false);
            if (ShouldFallbackToLowerPriorityProvider(latest))
            {
                var fallbackOutcome = await TryCheckWithFallbackProviderAsync(system, current, provider, ct).ConfigureAwait(false);
                outcome = fallbackOutcome ?? new BiosUpdateCheckOutcome(system, current, latest, provider.VendorId, provider.DisplayName);
            }
            else
            {
                outcome = new BiosUpdateCheckOutcome(system, current, latest, provider.VendorId, provider.DisplayName);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _log?.Warn($"BIOS provider '{provider.VendorId}' failed during update check: {ex.Message}");
            outcome = new BiosUpdateCheckOutcome(
                system,
                current,
                BiosLatestInfo.Failed(provider.VendorId, $"{provider.DisplayName} BIOS update check failed: {ex.Message}"),
                provider.VendorId,
                provider.DisplayName);
        }

        var ttl = outcome.Latest.Status is BiosCheckStatus.UpToDate or BiosCheckStatus.UpdateAvailable or BiosCheckStatus.UnsupportedHardware
            ? SuccessCacheTtl
            : TransientErrorCacheTtl;
        return new LookupCacheEntry(outcome.Current, outcome.Latest, outcome.ProviderId, outcome.ProviderDisplayName, _timeProvider.GetUtcNow() + ttl);
    }

    private readonly record struct LookupCacheKey(
        string ProviderId,
        string Manufacturer,
        string Model,
        string SystemSku,
        string BoardProduct,
        string CurrentVersion,
        string OsFamily,
        string Architecture)
    {
        public static LookupCacheKey Create(string providerId, BiosSystemIdentity system, BiosCurrentInfo current) => new(
            Norm(providerId),
            Norm(system.Manufacturer),
            Norm(system.Model),
            Norm(system.SystemSku),
            Norm(system.BoardProduct),
            Norm(current.Version),
            BiosVendorIdentity.IsWindows11(system.OsVersion) ? "WIN11" : "WIN10",
            Norm(system.Architecture));

        private static string Norm(string? value) => (value ?? "").Trim().ToUpperInvariant();
    }

    private sealed record LookupCacheEntry(
        BiosCurrentInfo Current,
        BiosLatestInfo Latest,
        string? ProviderId,
        string? ProviderDisplayName,
        DateTimeOffset ExpiresUtc)
    {
        public BiosUpdateCheckOutcome ToOutcome(BiosSystemIdentity system) =>
            new(system, Current, Latest, ProviderId, ProviderDisplayName);
    }

    internal const string FallbackToWindowsUpdateMetadataKey = "fallbackToWindowsUpdate";

    private static bool ShouldFallbackToLowerPriorityProvider(BiosLatestInfo latest) =>
        latest.Status == BiosCheckStatus.UnsupportedHardware
        && latest.Metadata is not null
        && latest.Metadata.TryGetValue(FallbackToWindowsUpdateMetadataKey, out var flag)
        && string.Equals(flag, "true", StringComparison.OrdinalIgnoreCase);

    private async Task<BiosUpdateCheckOutcome?> TryCheckWithFallbackProviderAsync(
        BiosSystemIdentity system,
        BiosCurrentInfo primaryCurrent,
        IBiosUpdateProvider primaryProvider,
        CancellationToken ct)
    {
        foreach (var candidate in Providers)
        {
            if (candidate.Priority >= primaryProvider.Priority)
                continue;
            if (!SafeCanHandle(candidate, system) || !candidate.Capabilities.CanCheckLatest)
                continue;

            BiosCurrentInfo fallbackCurrent;
            try
            {
                fallbackCurrent = await candidate.GetCurrentVersionAsync(system, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                _log?.Warn($"Fallback BIOS provider '{candidate.VendorId}' failed to read current version; using primary info: {ex.Message}");
                fallbackCurrent = primaryCurrent with { ProviderId = candidate.VendorId };
            }

            try
            {
                var fallbackLatest = await candidate.GetLatestVersionAsync(system, fallbackCurrent, ct).ConfigureAwait(false);
                if (fallbackLatest.Status is BiosCheckStatus.UpdateAvailable or BiosCheckStatus.UpToDate
                    || fallbackLatest.Metadata?.ContainsKey(WindowsUpdateBiosProvider.StaleCacheMetadataKey) == true)
                {
                    _log?.Info($"BIOS provider '{primaryProvider.VendorId}' had no vendor BIOS package; falling back to '{candidate.VendorId}' ({fallbackLatest.Status}).");
                    return new BiosUpdateCheckOutcome(system, fallbackCurrent, fallbackLatest, candidate.VendorId, candidate.DisplayName);
                }

                _log?.Warn($"Fallback BIOS provider '{candidate.VendorId}' returned {fallbackLatest.Status}: {fallbackLatest.Message}");
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                _log?.Warn($"Fallback BIOS provider '{candidate.VendorId}' failed during update check: {ex.Message}");
            }
        }

        return null;
    }

    public async Task<BiosSafetyCheckResult> EvaluateInstallSafetyAsync(BiosInstallRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var provider = SelectInstallProvider(request);
        var capabilities = provider?.Capabilities ?? new BiosProviderCapabilities();
        var snapshot = await _safetyProbe.ProbeAsync(ct).ConfigureAwait(false);
        return BiosInstallSafetyEvaluator.Evaluate(snapshot, request, capabilities);
    }

    public async Task<BiosInstallResult> InstallUpdateAsync(
        BiosInstallRequest request,
        IProgress<BiosInstallProgress>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var prev = request.Current.Version;
        var target = request.Target.LatestVersion;

        if (!request.Approved)
            return BiosInstallResult.Refused("Explicit operator approval is required before installing a BIOS update.", prev, target);

        if (request.Target.Status == BiosCheckStatus.UpToDate)
            return new BiosInstallResult(true, BiosInstallStatus.AlreadyUpToDate, PreviousVersion: prev, TargetVersion: target, Message: "BIOS is already up to date.");

        if (request.Target.Status != BiosCheckStatus.UpdateAvailable)
            return BiosInstallResult.Refused(request.Target.Message ?? "No installable BIOS update is available.", prev, target);

        var provider = SelectInstallProvider(request);
        if (provider is null)
            return BiosInstallResult.Unsupported("No BIOS update provider is registered for this hardware.", prev, target);

        if (!provider.Capabilities.CanInstall)
            return BiosInstallResult.Unsupported($"{provider.DisplayName} BIOS provider does not support automated installation.", prev, target);

        progress?.Report(new BiosInstallProgress(BiosInstallStage.CheckingPrerequisites, 0, "Checking power, BitLocker, and elevation prerequisites…"));
        var snapshot = await _safetyProbe.ProbeAsync(ct).ConfigureAwait(false);
        var safety = BiosInstallSafetyEvaluator.Evaluate(snapshot, request, provider.Capabilities);
        if (!safety.Passed)
        {
            var reason = string.Join(" ", safety.BlockingReasons);
            _log?.Warn($"BIOS update blocked by prerequisites ({provider.VendorId}, {prev} -> {target}): {reason}");
            progress?.Report(new BiosInstallProgress(BiosInstallStage.Failed, 0, reason));
            return BiosInstallResult.Blocked(reason, prev, target);
        }

        // Lets the provider continue when BitLocker suspension doesn't apply only if BitLocker is known to be off.
        request = request with { BitLockerKnownOff = snapshot.BitLockerActive == false || snapshot.BitLockerSuspended == true };

        var approver = string.IsNullOrWhiteSpace(request.ApprovedBy) ? "operator" : request.ApprovedBy.Trim();
        _log?.Info($"Starting BIOS update via '{provider.VendorId}' ({prev} -> {target}, approvedBy={approver}, allowReboot={request.AllowReboot}, suspendBitLocker={request.SuspendBitLocker}).");

        try
        {
            var result = await provider.InstallAsync(request, progress, ct).ConfigureAwait(false);
            _log?.Info($"BIOS update finished via '{provider.VendorId}': status={result.Status}, succeeded={result.Succeeded}, requiresReboot={result.RequiresReboot}, exitCode={result.ExitCode}.");
            return result;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _log?.Error($"BIOS update failed via '{provider.VendorId}': {ex.Message}");
            progress?.Report(new BiosInstallProgress(BiosInstallStage.Failed, 0, ex.Message));
            return BiosInstallResult.Failed($"{provider.DisplayName} BIOS installation failed: {ex.Message}", prev, target);
        }
        finally
        {
            ClearCache();
        }
    }
}
