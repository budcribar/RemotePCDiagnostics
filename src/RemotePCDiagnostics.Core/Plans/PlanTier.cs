namespace RemotePCDiagnostics.Core.Plans;

/// <summary>
/// The RPCD plans, lowest first. The order is the order of what they include: every plan includes everything in the plans below it.
/// Prices, names shown on the Plans page and the PC and tech limits of each plan live in the central plan table (the Portal's
/// <c>/api/plans</c> and the app's offline copy of it), not here. This enum is only what the app gates features by.
/// </summary>
public enum PlanTier
{
    /// <summary>The Microsoft Store app on its own: the checks the sandbox can run. No Agent, no account.</summary>
    Free = 0,
    /// <summary>The $9 plan: paid once, for one PC. Everything in Free, plus the Agent's checks, safe one-click repairs, updates and
    /// cleanup, with one-click undo. No Portal, no history, no live heat or fan readings, no drive wear.</summary>
    Home = 1,
    /// <summary>Monthly, for a tech: everything in Home, plus the Portal, history, live sensors and drive wear.</summary>
    Bench = 2,
    /// <summary>Monthly: Bench with higher PC and tech limits (limits are set in the plan table).</summary>
    Shop = 3,
    /// <summary>Monthly: Shop with higher PC and tech limits.</summary>
    Pro = 4,
    /// <summary>Monthly base price, for managed service providers.</summary>
    Msp = 5,
}

/// <summary>How a plan is paid for, which decides how its license is checked.</summary>
public enum PlanBilling
{
    /// <summary>Nothing to pay and no license.</summary>
    Free,
    /// <summary>Paid once, never expires, and only valid on the one PC it was bought for.</summary>
    OneTimeOnePc,
    /// <summary>A subscription: the license carries an expiry and the Portal enforces PC and tech limits.</summary>
    Monthly,
}

public static class PlanTiers
{
    /// <summary>
    /// The id of each plan, as the Portal's plan table and a license name it. Lower case, never shown to people.
    /// <c>home</c> is a working id for the $9 plan; rename it here and in the plan table together.
    /// </summary>
    public static string Id(PlanTier tier) => tier switch
    {
        PlanTier.Free => "free",
        PlanTier.Home => "home",
        PlanTier.Bench => "bench",
        PlanTier.Shop => "shop",
        PlanTier.Pro => "pro",
        PlanTier.Msp => "msp",
        _ => "free",
    };

    /// <summary>The plan for an id from the plan table or a license (case-insensitive), or null when the id isn't a known plan.</summary>
    public static PlanTier? Parse(string? id) => id?.Trim().ToLowerInvariant() switch
    {
        "free" => PlanTier.Free,
        "home" => PlanTier.Home,
        "bench" or "solo" => PlanTier.Bench,
        "shop" => PlanTier.Shop,
        "pro" => PlanTier.Pro,
        "msp" => PlanTier.Msp,
        _ => null,
    };

    public static PlanBilling Billing(PlanTier tier) => tier switch
    {
        PlanTier.Free => PlanBilling.Free,
        PlanTier.Home => PlanBilling.OneTimeOnePc,
        _ => PlanBilling.Monthly,
    };

    /// <summary>
    /// What the app says the $9 plan costs when it offers it on a locked feature. A stand-in until the app reads prices from the central
    /// plan table: change the price there and here together.
    /// </summary>
    public const string HomePriceText = "$9";
}
