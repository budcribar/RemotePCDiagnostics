using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Protected system files check: <c>sfc /verifyonly</c> (read-only).</summary>
public sealed class SfcVerifyOnlyModule(SystemCommandRunner commands) : WindowsIntegrityModule(commands)
{
    public const string ModuleName = ModuleSlugs.SfcVerifyOnly;
    public override string Name => ModuleName;
    public override Guid Id => ModuleIds.SfcVerifyOnly;
    public override string DisplayName => Localization.CoreText.ModuleName(Name, "Protected system files (SFC)");

    protected override string ToolExe => "sfc.exe";
    protected override string[] Arguments => ["/verifyonly"];

    // SFC prints localized progress lines ("Verification 42% complete.", "Überprüfung 42 % abgeschlossen.", etc.) with blank padding; strip those.
    protected override string CleanOutput(string output)
    {
        var lines = output.Split(['\r', '\n'])
            .Select(l => l.Trim())
            .Where(l => !System.Text.RegularExpressions.Regex.IsMatch(l,
                @"^(?:Verification|Überprüfung|Vérification|Verificación|Verificação)\s+\d{1,3}\s*%\s+(?:complete|abgeschlossen|terminée|completada|concluída)\.?$",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2)))
            .ToList();
        var compact = new List<string>(lines.Count);
        foreach (var line in lines)
        {
            if (line.Length == 0 && (compact.Count == 0 || compact[^1].Length == 0)) continue;
            compact.Add(line);
        }
        return string.Join("\n", compact).Trim();
    }

    /// <summary>Offers the gated DISM + SFC repair on any finished scan, plus SFC-only and restart when violations were found.</summary>
    protected override IReadOnlyList<AreaAction>? CardActions(DiagnosticStatus status) => status switch
    {
        DiagnosticStatus.Ok =>
        [
            new(RemediationKind.RepairWindowsSystemFiles, "Repair system files (DISM + SFC)", "", "Windows system files"),
        ],
        DiagnosticStatus.Warning =>
        [
            new(RemediationKind.RepairWindowsSystemFiles, "Repair system files (DISM + SFC)", "", "Windows system files"),
            new(RemediationKind.RepairSystemFiles, Localization.CoreText.L("Integrity.SfcRepairAction"), "", "Protected system files"),
            PendingUpdates.RestartAction,
        ],
        _ => null,
    };

    // Localized Windows Resource Protection phrases across Tier 1 Windows editions (en, es, de, fr, pt-BR, ja, zh-Hans).
    private static readonly string[] CleanPhrases =
    [
        "did not find any integrity violations",
        "no encontró ninguna infracción de integridad",
        "hat keine Integritätsverletzungen gefunden",
        "n'a trouvé aucune violation d'intégrité",
        "não encontrou nenhuma violação de integridade",
        "整合性違反を検出しませんでした",
        "未找到任何完整性冲突",
    ];

    private static readonly string[] ViolationPhrases =
    [
        "found integrity violations",
        "encontró infracciones de integridad",
        "hat Integritätsverletzungen gefunden",
        "a trouvé des violations d'intégrité",
        "encontrou violações de integridade",
        "整合性違反が検出されました",
        "发现了完整性冲突",
        "找到了损坏文件",
    ];

    private static bool ContainsAny(string output, string[] phrases) =>
        phrases.Any(p => Contains(output, p));

    protected override (DiagnosticStatus Status, string Summary) Interpret(string output, RemotePCDiagnostics.Core.Osquery.ProcessResult? result)
    {
        var status = Classify(ContainsAny(output, ViolationPhrases), ContainsAny(output, CleanPhrases), result);
        return (status, status switch
        {
            DiagnosticStatus.Ok => Localization.CoreText.L("Integrity.NoCorruption"),
            DiagnosticStatus.Warning => Localization.CoreText.L("Integrity.SfcViolations"),
            _ => Localization.CoreText.L("Integrity.CouldNotConfirm")
        });
    }

    /// <summary>
    /// SFC reports corruption only with "found integrity violations". Any other ending (another repair or DISM scan running, a restart
    /// pending, no administrator rights, no output at all) means no scan took place, so it is recorded as "Couldn't run" with the reason,
    /// never as Critical.
    /// </summary>
    protected override string? CouldNotRunReason(string output, RemotePCDiagnostics.Core.Osquery.ProcessResult? result) =>
        NoResultReason(output, result?.ExitCode, result is not null);

    /// <summary>Why <c>sfc /verifyonly</c> gave no verdict. <paramref name="returned"/> false: the tool didn't start or timed out.</summary>
    public static string NoResultReason(string output, int? exitCode, bool returned = true)
    {
        if (!returned)
            return "SFC did not start or did not finish within 30 minutes, so no scan result is available. " + ElevationService.AdminRepairHint;
        if (Contains(output, "servicing or repair operation") || Contains(output, "Wartungs- oder Reparaturvorgang"))
            return "SFC did not run because another servicing or repair operation is running (for example a DISM scan or Windows Update). Run SFC again when it has finished.";
        if (Contains(output, "system repair pending") || Contains(output, "Systemreparatur aus") || exitCode == WindowsRepair.RebootRequiredExitCode)
            return "SFC did not run because a system repair is waiting for a restart. Restart the PC, then run SFC again.";
        if (Contains(output, "must be an administrator") || Contains(output, "als Administrator"))
            return "SFC did not run because it needs administrator rights. " + ElevationService.AdminRepairHint;
        if (Contains(output, "could not start the repair service") || Contains(output, "Reparaturdienst nicht starten"))
            return "SFC did not run because Windows Resource Protection could not start its repair service (Windows Modules Installer). Restart the PC and try again.";
        if (Contains(output, "could not perform the requested operation") || Contains(output, "angeforderten Vorgang nicht ausführen"))
            return "SFC could not perform the scan, so no result is available. Run the DISM check, restart, then run SFC again.";
        var lastLine = LastMessageLine(output);
        if (lastLine is null)
            return $"SFC ended without any output (exit code {exitCode}), so no scan took place. Run it again; if this repeats, check whether a DISM scan or Windows Update is running.";
        return $"SFC ended without a scan result (exit code {exitCode}). Its last message was: \"{lastLine}\"";
    }
}
