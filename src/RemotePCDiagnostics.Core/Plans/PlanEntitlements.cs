namespace RemotePCDiagnostics.Core.Plans;

/// <summary>
/// Which plan this PC is on, and so what each feature looks like here (<see cref="PlanAccess"/>).
/// <list type="bullet">
/// <item>The shop's own installer (not the Store app): Bench, as today. The Portal enforces each plan's PC and tech limits.</item>
/// <item>The Store app with a valid license for this PC: that license's plan (the $9 plan, or a monthly one).</item>
/// <item>The Store app with its Agent connected to a shop: Bench, since the shop pays for it.</item>
/// <item>Otherwise the Store app is on Free.</item>
/// </list>
/// The plan is worked out again on every call, so it follows the Agent connecting and a license arriving without a restart.
/// </summary>
public sealed class PlanEntitlements
{
    private readonly Func<bool> _storeApp;
    private readonly Func<bool> _shopConnected;
    private readonly IPlanLicenseStore? _licenses;
    private readonly Func<string> _machineId;
    private readonly Func<DateTimeOffset> _clock;
    private readonly string? _publicKeyPem;
    private readonly PlanTier? _overrideTier;

    /// <param name="storeApp">True when this is the Microsoft Store app (packaged, sandboxed).</param>
    /// <param name="shopConnected">True when the Agent on this PC is connected to a shop's Portal.</param>
    /// <param name="licenses">Where the license the Portal issued for this PC is kept; null for none.</param>
    /// <param name="machineId">This PC's id, as licenses name it (<see cref="Benchmarks.MachineIdentity"/>).</param>
    /// <param name="overrideTier">A plan to use instead, for testing (Debug builds only set it).</param>
    public PlanEntitlements(Func<bool> storeApp, Func<bool> shopConnected, IPlanLicenseStore? licenses, Func<string> machineId,
        Func<DateTimeOffset>? clock = null, string? publicKeyPem = PlanLicenses.TrustedPublicKeyPem, PlanTier? overrideTier = null)
    {
        _storeApp = storeApp;
        _shopConnected = shopConnected;
        _licenses = licenses;
        _machineId = machineId;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _publicKeyPem = publicKeyPem;
        _overrideTier = overrideTier;
    }

    /// <summary>Everything unlocked, as before plans: hosts and tests that don't say otherwise.</summary>
    public static PlanEntitlements Unrestricted { get; } = new(() => false, () => false, null, () => "", overrideTier: PlanTier.Msp);

    public bool StoreApp => _storeApp();

    /// <summary>The license check for this PC (cached until the license file's text changes).</summary>
    public PlanLicenseCheck License
    {
        get
        {
            var text = _licenses?.Read();
            var cached = _cache;
            if (cached is not null && string.Equals(cached.Text, text, StringComparison.Ordinal)
                && !(cached.Check.License?.ExpiresUtc is { } end && end <= _clock())) return cached.Check;
            var check = PlanLicenses.Check(text, SafeMachineId(), _clock(), _publicKeyPem);
            _cache = new CachedCheck(text, check);
            return check;
        }
    }

    private sealed record CachedCheck(string? Text, PlanLicenseCheck Check);
    private volatile CachedCheck? _cache;

    private string SafeMachineId()
    {
        try { return _machineId() ?? ""; }
        catch { return ""; }
    }

    /// <summary>The plan this PC is on now.</summary>
    public PlanTier Tier
    {
        get
        {
            if (_overrideTier is { } forced) return forced;
            if (!StoreApp) return PlanTier.Bench;
            var licensed = License is { IsValid: true, Tier: { } t } ? t : PlanTier.Free;
            var shop = _shopConnected() ? PlanTier.Bench : PlanTier.Free;
            return licensed > shop ? licensed : shop;
        }
    }

    public PlanAccess Access(PlanFeature feature) => PlanFeatures.Access(Tier, feature, StoreApp);

    /// <summary>True when the plan includes <paramref name="feature"/>.</summary>
    public bool Has(PlanFeature feature) => Access(feature) == PlanAccess.Unlocked;

    /// <summary>What a check or test looks like here (see <see cref="PlanFeatures.ForModule"/>).</summary>
    public PlanAccess AccessForModule(ModuleDescriptor? descriptor, string slug) =>
        Access(PlanFeatures.ForModule(slug, descriptor?.RequiresAgent == true, descriptor?.Kind ?? ModuleKind.Check, descriptor?.Page));
}
