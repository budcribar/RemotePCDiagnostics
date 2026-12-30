using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Windows component store check: <c>dism /Online /Cleanup-Image /ScanHealth</c> (read-only).</summary>
public sealed class DismScanHealthModule(SystemCommandRunner commands) : WindowsIntegrityModule(commands)
{
    public const string ModuleName = ModuleSlugs.DismScanHealth;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.DismScanHealth;
    public override string DisplayName => Localization.CoreText.ModuleName(Name, "Windows component store (DISM)");

    /// <summary>The DISM ScanHealth message when the store is corrupt but DISM says it can't be repaired.</summary>
    public static string CannotBeRepairedSummary => Localization.CoreText.L("Integrity.DismCannotRepair");

    protected override string ToolExe => "dism.exe";
    protected override string[] Arguments => ["/English", "/Online", "/Cleanup-Image", "/ScanHealth"];
    protected override bool InterpretWithoutResult => true;

    private readonly string _cbsPath = WindowsLog("CBS", "CBS.log");
    private readonly string _dismPath = WindowsLog("DISM", "dism.log");
    private long? _cbsOffset, _dismOffset;

    protected override void OnScanStarting()
    {
        _cbsOffset = LogLength(_cbsPath);
        _dismOffset = LogLength(_dismPath);
    }

    // DISM draws "[====  42.0%  ====]" progress bars into its output; drop those lines.
    protected override string CleanOutput(string output) =>
        System.Text.RegularExpressions.Regex.Replace(output,
            @"(?m)^[ \t]*\[[= \t]*\d{1,3}(?:[.,]\d+)?%[= \t]*\][ \t]*\r?(?:\n|$)", "",
            System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(2)).Trim();

    // Localized Windows DISM /ScanHealth phrases across Tier 1 Windows editions (en, es, de, fr, pt-BR, ja, zh-Hans).
    private static readonly string[] CleanPhrases =
    [
        "No component store corruption detected",
        "No se detectaron daños en el almacén de componentes",
        "Es wurde keine Komponentenspeicherbeschädigung erkannt",
        "Aucun endommagement du magasin de composants n'a été détecté",
        "Nenhuma corrupção do repositório de componentes detectada",
        "コンポーネント ストアの破損は検出されませんでした",
        "未检测到组件存储损坏",
    ];

    private static readonly string[] RepairablePhrases =
    [
        "component store is repairable",
        "almacén de componentes es reparable",
        "Komponentenspeicher kann repariert werden",
        "magasin de composants est réparable",
        "repositório de componentes é reparável",
        "コンポーネント ストアは修復できます",
        "组件存储可以修复",
    ];

    private static readonly string[] CannotRepairPhrases =
    [
        "component store cannot be repaired",
        "almacén de componentes no se puede reparar",
        "Komponentenspeicher kann nicht repariert werden",
        "magasin de composants ne peut pas être réparé",
        "repositório de componentes não pode ser reparado",
        "コンポーネント ストアを修復できません",
        "无法修复组件存储",
    ];

    private static bool ContainsAny(string output, string[] phrases) =>
        phrases.Any(p => Contains(output, p));

    protected override (DiagnosticStatus Status, string Summary) Interpret(string output, RemotePCDiagnostics.Core.Osquery.ProcessResult? result)
    {
        var cannotRepair = ContainsAny(output, CannotRepairPhrases);
        var status = Classify(ContainsAny(output, RepairablePhrases) || cannotRepair,
            ContainsAny(output, CleanPhrases), result);
        return (status, status switch
        {
            DiagnosticStatus.Ok => Localization.CoreText.L("Integrity.NoCorruption"),
            DiagnosticStatus.Warning when cannotRepair => CannotBeRepairedSummary,
            DiagnosticStatus.Warning => Localization.CoreText.L("Integrity.DismRepairable"),
            _ => Localization.CoreText.L("Integrity.CouldNotConfirm")
        });
    }

    /// <summary>
    /// ScanHealth reports corruption or a clean store; any other ending (an "Error:" code, another servicing operation, a pending restart,
    /// no output) means DISM gave no verdict, so it is recorded as "Couldn't run" with the reason, never as Critical.
    /// </summary>
    protected override string? CouldNotRunReason(string output, RemotePCDiagnostics.Core.Osquery.ProcessResult? result) =>
        NoResultReason(output, result?.ExitCode, result is not null, RanOutOfTime);

    /// <summary>Why <c>DISM /ScanHealth</c> gave no verdict. <paramref name="returned"/> false: the tool didn't start or timed out.</summary>
    public static string NoResultReason(string output, int? exitCode, bool returned = true, bool ranOutOfTime = false)
    {
        if (ranOutOfTime)
            return Localization.CoreText.L("Integrity.RanOutOfTime", "DISM");
        if (!returned)
            return "DISM did not start or did not finish within 30 minutes, so no scan result is available. " + ElevationService.AdminRepairHint;
        if (Contains(output, "another servicing") || Contains(output, "0x800700b7") || Contains(output, "0x80070020"))
            return "DISM did not run because another servicing or repair operation is running (for example SFC or Windows Update). Run the scan again when it has finished.";
        if (Contains(output, WindowsRepair.PendingOperationsCode) || Contains(output, "0x800f082f") || exitCode == WindowsRepair.RebootRequiredExitCode)
            return "DISM did not run because a servicing operation is waiting for a restart. Restart the PC, then run the scan again.";
        if (Contains(output, "Elevated permissions") || exitCode == 740)
            return "DISM did not run because it needs administrator rights. " + ElevationService.AdminRepairHint;
        var lines = output.Split(['\r', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        var errorAt = Array.FindLastIndex(lines, l => l.StartsWith("Error:", StringComparison.OrdinalIgnoreCase));
        if (errorAt >= 0)
        {
            var message = errorAt + 1 < lines.Length && !lines[errorAt + 1].Contains("dism.log", StringComparison.OrdinalIgnoreCase) ? " " + lines[errorAt + 1] : "";
            return $"DISM stopped before it could report a result ({lines[errorAt]}).{message} See the DISM log details below.";
        }
        var lastLine = LastMessageLine(output);
        return lastLine is null
            ? $"DISM ended without any output (exit code {exitCode}), so no scan took place. Run it again; if this repeats, check whether SFC or Windows Update is running."
            : $"DISM ended without a scan result (exit code {exitCode}). Its last message was: \"{lastLine}\"";
    }

    /// <summary>Finds Windows images to repair from (mounted ISOs, USB install media). Replaceable for tests.</summary>
    public Func<IReadOnlyList<string>> FindImages { get; init; } = WindowsImages.FindOnDrives;

    /// <summary>
    /// The single steps for this result. Analyze and cleanup are offered for any finished scan; the repairs and the restart only when
    /// the scan found corruption. One repair-from-image button per Windows image found on this PC's drives.
    /// </summary>
    protected override IReadOnlyList<AreaAction>? CardActions(DiagnosticStatus status) =>
        Actions(status, status == DiagnosticStatus.Warning ? _images ??= FindImages() : []);

    private IReadOnlyList<string>? _images;

    /// <summary>Title of the row that says what to do when no Windows image is available to repair from.</summary>
    public const string NoImageRowTitle = "Repair from a Windows image";
    /// <summary>
    /// Shown on a corrupt store when no Windows image is on this PC's drives: Repair from Windows Update fails with 0x800F0915 when Windows
    /// Update lacks the files, and the only other source is an image, so say how to get the repair-from-image button.
    /// </summary>
    public const string NoImageRowText = "No Windows image (install.wim or install.esd) was found on this PC's drives. If Repair from Windows Update fails "
        + "because the repair files are missing (0x800F0915), mount a Windows ISO of the same version and edition as this PC, "
        + "then run this check again to get a Repair from image button.";

    protected override void AddStatusRows(List<AreaRow> rows, DiagnosticStatus status)
    {
        _images = null;
        if (status != DiagnosticStatus.Warning) return;
        _images = FindImages();
        if (!_images.Any(WindowsRepair.IsImagePath)) rows.Add(new(AreaLevel.Neutral, [NoImageRowTitle, NoImageRowText]));
    }

    public static IReadOnlyList<AreaAction>? Actions(DiagnosticStatus status, IReadOnlyList<string> images)
    {
        if (status is not (DiagnosticStatus.Ok or DiagnosticStatus.Warning)) return null;
        var actions = new List<AreaAction>
        {
            new(RemediationKind.AnalyzeComponentStore, Localization.CoreText.L("Integrity.DismAnalyzeAction"), "", "Windows component store"),
            new(RemediationKind.CleanUpComponentStore, Localization.CoreText.L("Integrity.DismCleanUpAction"), "", "Windows component store"),
            new(RemediationKind.RepairWindowsSystemFiles, "Repair system files (DISM + SFC)", "", "Windows system files"),
        };
        if (status != DiagnosticStatus.Warning) return actions;
        actions.Add(new(RemediationKind.RepairComponentStore, Localization.CoreText.L("Integrity.DismRepairWuAction"), "", "Windows component store"));
        actions.AddRange(images.Where(WindowsRepair.IsImagePath).Take(4)
            .Select(path => new AreaAction(RemediationKind.RepairComponentStoreFromImage, Localization.CoreText.L("Integrity.DismRepairImageAction", path), path, path)));
        actions.Add(PendingUpdates.RestartAction);
        return actions;
    }

    protected override void AddProblemEvidence(List<AreaRow> rows)
    {
        var cbs = ReadLogEvidence(_cbsPath, _cbsOffset);
        var dism = ReadLogEvidence(_dismPath, _dismOffset);
        rows.Add(new(AreaLevel.Neutral, ["CBS summary", SummarizeCbs(cbs)]));
        rows.Add(new(AreaLevel.Neutral, ["CBS findings during scan", cbs]));
        rows.Add(new(AreaLevel.Neutral, ["DISM summary", WindowsRepair.SummarizeDism(dism)]));
        rows.Add(new(AreaLevel.Neutral, ["DISM log errors during scan", dism]));
    }
}
