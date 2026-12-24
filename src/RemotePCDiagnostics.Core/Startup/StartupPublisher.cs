namespace RemotePCDiagnostics.Core.Startup;

public enum PublisherClass { Unknown, Microsoft, PcMaker, ThirdParty, Unsigned }

/// <summary>Who made a startup program. <see cref="Name"/> is the signer or, failing that, the company the file names.</summary>
public sealed record StartupPublisher(PublisherClass Class, string Name)
{
    /// <summary>A company's name starts with one of these, followed by a space, comma, period or nothing.</summary>
    private static readonly string[] PcMakers = ["HP", "Hewlett-Packard", "Hewlett Packard", "Lenovo", "Dell", "ASUSTeK", "ASUS", "Acer"];

    /// <summary>How Store packages of the PC makers begin (HP's and ASUS's use a publisher code).</summary>
    private static readonly string[] MakerPackages = ["AD2F1837.", "E046963F.", "LenovoCorporation", "LenovoCompanyLimited", "DellInc.", "B9ECED6F.", "AcerIncorporated."];

    private const string MicrosoftPackageId = "8wekyb3d8bbwe";
    private const string WindowsPackageId = "cw5n1h2txyewy";

    public string Label => Class switch
    {
        PublisherClass.Microsoft => "Microsoft",
        PublisherClass.PcMaker => $"{Name} (PC maker)",
        PublisherClass.Unsigned => Name.Length > 0 ? $"Unsigned (says {Name})" : "Unsigned",
        PublisherClass.ThirdParty => Name,
        _ => "Unknown",
    };

    public static bool IsPcMaker(string company) => PcMakers.Any(m => Names(company, m));

    private static bool Names(string company, string maker) =>
        company.StartsWith(maker, StringComparison.OrdinalIgnoreCase) && (company.Length == maker.Length || !char.IsLetterOrDigit(company[maker.Length]));

    /// <summary>From what the file says about itself. A signature Windows doesn't accept counts as none.</summary>
    public static StartupPublisher Of(StartupProgramFact? fact)
    {
        if (fact is not { Exists: true } || StartupCommand.IsHost(fact.Path ?? "")) return new(PublisherClass.Unknown, "");
        var company = (fact.Signer is { Length: > 0 } s ? s : fact.Company ?? "").Trim();
        // Windows' own files are usually signed by a catalog, which the file's own signature doesn't show.
        if (fact.Signed == false && !(fact.InWindowsFolder && Names(company, "Microsoft"))) return new(PublisherClass.Unsigned, company);
        return company.Length == 0 ? new(PublisherClass.Unknown, "")
            : Names(company, "Microsoft") ? new(PublisherClass.Microsoft, company)
            : new(IsPcMaker(company) ? PublisherClass.PcMaker : PublisherClass.ThirdParty, company);
    }

    /// <summary>From a Store package's family name: Microsoft's publisher id, a PC maker's prefix, else a third party (Store apps are always signed).</summary>
    public static StartupPublisher OfPackage(string family)
    {
        if (family.EndsWith("_" + MicrosoftPackageId, StringComparison.OrdinalIgnoreCase) || family.EndsWith("_" + WindowsPackageId, StringComparison.OrdinalIgnoreCase))
            return new(PublisherClass.Microsoft, "Microsoft");
        return new(MakerPackages.Any(p => family.StartsWith(p, StringComparison.OrdinalIgnoreCase)) ? PublisherClass.PcMaker : PublisherClass.ThirdParty, "Store app");
    }
}
