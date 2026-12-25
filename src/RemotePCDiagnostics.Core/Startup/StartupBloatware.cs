namespace RemotePCDiagnostics.Core.Startup;

public enum BloatKind
{
    /// <summary>A trial or a promotion the PC maker is paid to include.</summary>
    Trial,
    /// <summary>The PC maker's own extra app or helper: some people use it (driver updates, warranty), the PC works without it.</summary>
    MakerExtra,
}

/// <param name="Name">What it is, for the person.</param>
/// <param name="Why">What it does, and what stops working when it doesn't start.</param>
/// <param name="Marks">Text that names it in an entry's name, command or package, compared ignoring case.</param>
/// <param name="Services">Its Windows services, by exact service name. Only these can be set to Manual.</param>
/// <param name="Security">Antivirus or other protection: flagged, but never turned off here, since a half-stopped antivirus can leave the PC unprotected.</param>
public sealed record BloatRule(string Name, BloatKind Kind, string Why, IReadOnlyList<string> Marks, IReadOnlyList<string>? Services = null, bool Security = false);

/// <summary>
/// Trials and PC makers' extras known to come preinstalled on HP, Lenovo, Dell, ASUS and Acer PCs. Drivers and hotkey helpers are left out on
/// purpose (ASUSOptimization, Lenovo's ImControllerService, HP Hotkey Support): special keys and power modes depend on them.
/// </summary>
public static class StartupBloatware
{
    private const string TrialNote = "Often preinstalled as a trial. ";

    public static IReadOnlyList<BloatRule> Rules { get; } =
    [
        // Trials and promotions
        // Before McAfee: it isn't the antivirus, so stopping it leaves nothing unprotected.
        new("McAfee WebAdvisor", BloatKind.Trial, "A browser add-on that warns about risky websites, often installed along with other software. It isn't an antivirus.", ["WebAdvisor"]),
        new("McAfee", BloatKind.Trial, TrialNote + "If nobody pays for it, uninstall it: Windows Security then protects the PC.", ["McAfee"], Security: true),
        new("Norton", BloatKind.Trial, TrialNote + "If nobody pays for it, uninstall it: Windows Security then protects the PC.", ["Norton Security", "Norton 360", "NortonLifeLock", "NortonSecurity", @"\Norton\"], Security: true),
        new("WildTangent Games", BloatKind.Trial, "A preinstalled store of trial games.", ["WildTangent"], ["GamesAppIntegrationService"]),
        new("ExpressVPN", BloatKind.Trial, TrialNote + "Without a subscription it does nothing.", ["ExpressVPN"]),
        new("Booking.com", BloatKind.Trial, "An advertisement preinstalled by the PC maker.", ["Booking.com"]),
        new("PowerENGAGE", BloatKind.Trial, "Shows registration reminders and offers for the printer or PC maker.", ["PowerENGAGE"]),
        new("Lenovo App Explorer", BloatKind.Trial, "A preinstalled store that suggests apps.", ["Lenovo App Explorer", "SweetLabs", "Host App Service"]),
        new("Lenovo Now", BloatKind.Trial, "Shows Lenovo offers and registration reminders.", ["LenovoNow", "Lenovo Now"]),
        new("ASUS GIFTBOX", BloatKind.Trial, "Suggests apps and offers from ASUS.", ["ASUS GIFTBOX", "ASUSGiftBox"]),
        new("HP JumpStart", BloatKind.Trial, "HP's welcome app: setup tips, offers and registration.", ["HP JumpStart", "HPJumpStart"]),
        new("Acer Jumpstart", BloatKind.Trial, "Acer's welcome app: suggested apps and offers.", ["Acer Jumpstart", "AcerJumpstart", "Acer Collection"]),
        new("Dell Customer Connect", BloatKind.Trial, "Shows Dell surveys and offers.", ["Dell Customer Connect", "DellCustomerConnect", "Dell Product Registration", "DellProductRegistration"]),

        // PC makers' own extras
        new("HP Touchpoint Analytics", BloatKind.MakerExtra, "Sends usage and hardware data to HP. The PC works the same without it.", ["TouchpointAnalytics", "Touchpoint Analytics"], ["HpTouchpointAnalyticsService"]),
        new("HP Support Assistant", BloatKind.MakerExtra, "Looks for HP updates and shows support messages. It still works when you open it.", ["HP Support Assistant", "HPSupportAssistant", "HP Support Framework", "HPSupportSolutionsFramework"], ["HPSupportSolutionsFrameworkService"]),
        new("HP Insights / HP helper services", BloatKind.MakerExtra, "Helpers for HP's own apps. Those apps start them when needed.", ["HPAppHelperCap", "HPDiagsCap", "HPNetworkCap", "HPSysInfoCap"], ["HPAppHelperCap", "HPDiagsCap", "HPNetworkCap", "HPSysInfoCap"]),
        new("Lenovo Vantage", BloatKind.MakerExtra, "Lenovo's updates and settings app. It still works when you open it.", ["LenovoVantage", "Lenovo Vantage", "LenovoCompanion"], ["LenovoVantageService"]),
        new("Dell SupportAssist", BloatKind.MakerExtra, "Scans the PC and suggests Dell updates and support plans. It still works when you open it.", ["SupportAssist"], ["SupportAssistAgent"]),
        new("Dell Data Vault", BloatKind.MakerExtra, "Collects hardware data for Dell SupportAssist.", ["DellDataVault", "Dell Data Vault"], ["DDVDataCollector", "DDVRulesProcessor", "DDVCollectorSvcApi"]),
        new("Dell Digital Delivery", BloatKind.MakerExtra, "Downloads software bought with the PC. Not needed once that is installed.", ["Dell Digital Delivery", "DellDigitalDelivery"]),
        new("MyASUS", BloatKind.MakerExtra, "ASUS's support and settings app. It still works when you open it.", ["MyASUS", "ASUSPCAssistant"]),
        new("Armoury Crate", BloatKind.MakerExtra, "ASUS's app for lighting and game profiles. Lighting may go back to its default until it's opened.", ["Armoury Crate", "ArmouryCrate"], ["ArmouryCrateService"]),
        new("ASUS Live Update", BloatKind.MakerExtra, "An old ASUS updater, replaced by MyASUS.", ["ASUS Live Update", "ASUSLiveUpdate"]),
        new("Acer Care Center", BloatKind.MakerExtra, "Acer's checkup and update app. It still works when you open it.", ["Acer Care Center", "AcerCareCenter", @"\Care Center\"], ["ACCSvc"]),
    ];

    /// <summary>The rule an entry matches by its name, command or package, or null.</summary>
    public static BloatRule? Match(params ReadOnlySpan<string> texts)
    {
        foreach (var rule in Rules)
            foreach (var text in texts)
                if (rule.Marks.Any(m => text.Contains(m, StringComparison.OrdinalIgnoreCase))) return rule;
        return null;
    }

    /// <summary>The rule a Windows service belongs to, by its exact name, or null.</summary>
    public static BloatRule? ForService(string service) =>
        Rules.FirstOrDefault(r => r.Services?.Contains(service, StringComparer.OrdinalIgnoreCase) == true);
}
