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

    // SFC prints localized progress lines ("Verification 42% complete.", "Überprüfung 42 % abgeschlossen.", "検証 42% が完了しました。", "验证 42% 已完成。", etc.) with blank padding; strip those.
    protected override string CleanOutput(string output)
    {
        var lines = output.Split(['\r', '\n'])
            .Select(l => l.Trim())
            .Where(l => !System.Text.RegularExpressions.Regex.IsMatch(l,
                @"^(?:(?:Verification|Überprüfung|Vérification|Verificación|Verificação)\s+\d{1,3}\s*%\s+(?:complete|abgeschlossen|terminée|completada|concluída)\.?|(?:検証|验证)\s*\d{1,3}\s*%\s*(?:が完了しました|已完成)[。.]?)$",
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
        NoResultReason(output, result?.ExitCode, result is not null, RanOutOfTime);

    private static readonly string[] ServicingBusyPhrases =
    [
        "servicing or repair operation",
        "Wartungs- oder Reparaturvorgang",
        "operación de mantenimiento o reparación",
        "opération de maintenance ou de réparation",
        "operação de manutenção ou reparo",
        "サービス操作または修復操作",
        "服务或修复操作",
    ];

    private static readonly string[] RepairPendingPhrases =
    [
        "system repair pending",
        "Systemreparatur aus",
        "reparación del sistema pendiente",
        "réparation du système en attente",
        "reparo do sistema pendente",
        "システムの修復が保留",
        "挂起的系统修复",
    ];

    private static readonly string[] AdminRequiredPhrases =
    [
        "must be an administrator",
        "als Administrator",
        "debe ser un administrador",
        "vous devez être administrateur",
        "precisa ser um administrador",
        "管理者である必要があります",
        "必须是管理员",
    ];

    private static readonly string[] ServiceStartFailedPhrases =
    [
        "could not start the repair service",
        "Reparaturdienst nicht starten",
        "no pudo iniciar el servicio de reparación",
        "n'a pas pu démarrer le service de réparation",
        "não pôde iniciar o serviço de reparo",
        "修復サービスを開始できませんでした",
        "无法启动修复服务",
    ];

    private static readonly string[] OperationFailedPhrases =
    [
        "could not perform the requested operation",
        "angeforderten Vorgang nicht ausführen",
        "no pudo realizar la operación solicitada",
        "n'a pas réussi à effectuer l'opération demandée",
        "não pôde executar a operação solicitada",
        "要求された操作を実行できませんでした",
        "无法执行请求的操作",
    ];

    /// <summary>Why <c>sfc /verifyonly</c> gave no verdict. <paramref name="returned"/> false: the tool didn't start or timed out.</summary>
    public static string NoResultReason(string output, int? exitCode, bool returned = true, bool ranOutOfTime = false)
    {
        if (ranOutOfTime)
            return Localization.CoreText.L("Integrity.RanOutOfTime", "SFC");
        if (!returned)
            return "SFC did not start or did not finish within 30 minutes, so no scan result is available. " + ElevationService.AdminRepairHint;
        if (ContainsAny(output, ServicingBusyPhrases))
            return "SFC did not run because another servicing or repair operation is running (for example a DISM scan or Windows Update). Run SFC again when it has finished.";
        if (ContainsAny(output, RepairPendingPhrases) || exitCode == WindowsRepair.RebootRequiredExitCode)
            return Localization.CoreText.L("Summary.SfcRebootPending");
        if (ContainsAny(output, AdminRequiredPhrases))
            return "SFC did not run because it needs administrator rights. " + ElevationService.AdminRepairHint;
        if (ContainsAny(output, ServiceStartFailedPhrases))
            return "SFC did not run because Windows Resource Protection could not start its repair service (Windows Modules Installer). Restart the PC and try again.";
        if (ContainsAny(output, OperationFailedPhrases))
            return "SFC could not perform the scan, so no result is available. Run the DISM check, restart, then run SFC again.";
        var lastLine = LastMessageLine(output);
        if (lastLine is null)
            return $"SFC ended without any output (exit code {exitCode}), so no scan took place. Run it again; if this repeats, check whether a DISM scan or Windows Update is running.";
        return $"SFC ended without a scan result (exit code {exitCode}). Its last message was: \"{lastLine}\"";
    }
}
