using System.Globalization;
using System.Resources;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI.Localization;

namespace RemotePCDiagnostics.Tests;

[Collection("Localization")]
public sealed partial class LocalizationTests
{
    /// <summary>A test that started the app (the composition, the main layout) left its language set for the whole process.</summary>
    public LocalizationTests() => SupportedLanguages.ResetActiveCultureForTests();

    private static readonly string[] Tier1SatelliteCodes = ["es", "de", "fr", "pt-BR", "ja", "zh-Hans"];

    [Theory]
    [InlineData(null, null)]
    [InlineData("", null)]
    [InlineData("auto", null)]
    [InlineData("system", null)]
    [InlineData("en", "en-US")]
    [InlineData("en-GB", "en-US")]
    [InlineData("es-MX", "es")]
    [InlineData("de-AT", "de")]
    [InlineData("fr-CA", "fr")]
    [InlineData("pt", "pt-BR")]
    [InlineData("pt_BR", "pt-BR")]
    [InlineData("ja-JP", "ja")]
    [InlineData("zh", "zh-Hans")]
    [InlineData("zh-CN", "zh-Hans")]
    [InlineData("zh-SG", "zh-Hans")]
    [InlineData("zh-Hans", "zh-Hans")]
    [InlineData("zh-Hans-CN", "zh-Hans")]
    [InlineData("zh-Hans-SG", "zh-Hans")]
    [InlineData("ko-KR", null)]
    public void Normalize_maps_regional_tags_to_canonical_tier1_codes(string? input, string? expected)
    {
        Assert.Equal(expected, SupportedLanguages.Normalize(input));
    }

    [Fact]
    public void ResolveEffectiveCode_prefers_explicit_preference_then_system_then_english()
    {
        Assert.Equal("de", SupportedLanguages.ResolveEffectiveCode("de-CH", CultureInfo.GetCultureInfo("ja-JP")));
        Assert.Equal("ja", SupportedLanguages.ResolveEffectiveCode(null, CultureInfo.GetCultureInfo("ja-JP")));
        Assert.Equal("en-US", SupportedLanguages.ResolveEffectiveCode(null, CultureInfo.GetCultureInfo("ko-KR")));
    }

    [Fact]
    public void AppendLangQuery_appends_lang_for_non_english_and_omits_for_english()
    {
        Assert.Equal("https://mcp.peakswc.com/upgrade",
            SupportedLanguages.AppendLangQuery("https://mcp.peakswc.com/upgrade", "en-US"));
        Assert.Equal("https://mcp.peakswc.com/upgrade?lang=de",
            SupportedLanguages.AppendLangQuery("https://mcp.peakswc.com/upgrade", "de"));
        Assert.Equal("https://mcp.peakswc.com/upgrade?plan=solo&lang=pt-BR",
            SupportedLanguages.AppendLangQuery("https://mcp.peakswc.com/upgrade?plan=solo", "pt-BR"));
    }

    [Fact]
    public void Apply_persists_across_execution_contexts_with_stale_CurrentUICulture()
    {
        var previous = CultureInfo.CurrentUICulture;
        var previousDefault = CultureInfo.DefaultThreadCurrentUICulture;
        try
        {
            SupportedLanguages.Apply("es");
            // Simulate a Blazor Dispatcher / ThreadPool execution context that captured en-US at startup.
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
            Assert.Equal("es", SupportedLanguages.CurrentCode);
            Assert.Equal("Panel", UiText.L("Nav.Dashboard"));
            Assert.Equal("Informe de servicio de PC", CoreText.L("Report.Title"));
        }
        finally
        {
            SupportedLanguages.ResetActiveCultureForTests();
            CultureInfo.DefaultThreadCurrentUICulture = previousDefault;
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public void Hands_on_module_display_names_update_when_language_switches_from_spanish_to_english()
    {
        var previous = CultureInfo.CurrentUICulture;
        var previousDefault = CultureInfo.DefaultThreadCurrentUICulture;
        try
        {
            SupportedLanguages.Apply("es");
            var qa = new RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService();
            var kb = new KeyboardTestModule(qa);
            var disp = new DisplayTestModule(qa);
            var ptr = new PointerTestModule(new RemotePCDiagnostics.Core.Input.PointerTestService(), qa);

            Assert.Equal("Matriz del teclado y rollover (NKRO)", kb.DisplayName);
            Assert.Equal("Comprobación de píxeles muertos y táctil", disp.DisplayName);
            Assert.Equal("Ratón, panel táctil y pantalla táctil", ptr.DisplayName);

            SupportedLanguages.Apply("en-US");
            Assert.Equal("Keyboard test (every key)", kb.DisplayName);
            Assert.Equal("Display test (dead pixels & touch)", disp.DisplayName);
            Assert.Equal("Mouse, touchpad & touchscreen test", ptr.DisplayName);
        }
        finally
        {
            SupportedLanguages.ResetActiveCultureForTests();
            CultureInfo.DefaultThreadCurrentUICulture = previousDefault;
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public void Module_names_hands_on_results_and_program_update_labels_are_translated_in_all_tier1_languages()
    {
        // English lives in the neutral resources (NeutralLanguage is en-US). A missing key makes GetString return
        // null and CoreText.L/UiText.L return the key name, which also differs from the English text.
        var cultures = new[] { "en-US" }.Concat(Tier1SatelliteCodes).Select(CultureInfo.GetCultureInfo).ToArray();
        foreach (var resources in new[] { CoreText.Resources, UiText.Resources })
        {
            var neutral = resources.GetResourceSet(cultures[0], createIfNotExists: true, tryParents: false);
            Assert.True(neutral is not null, $"No {cultures[0].Name} resource set for {resources.BaseName}.");
            foreach (var key in ResourceKeys(neutral!))
            {
                foreach (var culture in cultures)
                {
                    var found = ResourceValue(resources, key, culture);
                    Assert.False(string.IsNullOrEmpty(found),
                        $"Resource '{key}' is missing for {culture.Name}. Lookup would return the key name, which differs from the English text.");
                    Assert.NotEqual(key, found);
                }
            }
            // A key that is not in the resources comes back null, not the key name and not an English fallback.
            foreach (var culture in cultures)
                Assert.True(string.IsNullOrEmpty(ResourceValue(resources, "This.Key.Is.Not.In.The.Resources", culture)));
        }

        var previousUiCulture = CultureInfo.CurrentUICulture;
        try
        {
            foreach (var code in Tier1SatelliteCodes)
            {
                CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(code);
                Assert.NotEqual("Keyboard", CoreText.L("Module.KeyboardTest"));
                Assert.NotEqual("Display", CoreText.L("Module.DisplayTest"));
                Assert.NotEqual("Pointer", CoreText.L("Module.PointerTest"));
                Assert.NotEqual("Benchmark", CoreText.L("Module.Benchmark"));
                Assert.DoesNotContain("Windows image & system files", CoreText.L("Module.WindowsIntegrity"), StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("passed.", CoreText.L("Module.Result.Passed", "Keyboard"), StringComparison.OrdinalIgnoreCase);
                Assert.NotEqual("Phased rollout", CoreText.L("Mod.Programs.PhasedRollout"));
                Assert.DoesNotContain("Phased updates", CoreText.L("Mod.Programs.PhasedNote"), StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("Kept-back updates", CoreText.L("Mod.Programs.KeptBackNote"), StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("held back", CoreText.L("Mod.Programs.UpdatesHeldBack", 2), StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("All settings", UiText.L("SecurityAudit.AllSettings", 3), StringComparison.OrdinalIgnoreCase);
            }

            // The German label is the same word as English. It is still a real resource, not the missing-key fallback.
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("de");
            var germanUpdate = ResourceValue(CoreText.Resources, "Mod.Programs.Update", CultureInfo.GetCultureInfo("de"));
            Assert.Equal("Update", germanUpdate);
            Assert.Equal("Update", CoreText.L("Mod.Programs.Update"));
            Assert.NotEqual("Mod.Programs.Update", germanUpdate);
        }
        finally
        {
            CultureInfo.CurrentUICulture = previousUiCulture;
        }
    }

    private static IEnumerable<string> ResourceKeys(ResourceSet set)
    {
        foreach (System.Collections.DictionaryEntry entry in set)
        {
            if (entry.Key is string key && key.Length > 0)
                yield return key;
        }
    }

    /// <summary>The value stored for <paramref name="key"/> in that culture's own resources, without parent fallback.</summary>
    private static string? ResourceValue(ResourceManager resources, string key, CultureInfo culture)
    {
        var set = resources.GetResourceSet(culture, createIfNotExists: true, tryParents: false);
        Assert.True(set is not null, $"No {culture.Name} resource set for {resources.BaseName}. A missing satellite would fall back to English instead of failing.");
        return set!.GetString(key);
    }

    [Theory]
    [InlineData("en-US", "Dashboard")]
    [InlineData("es", "Panel")]
    [InlineData("de", "Übersicht")]
    [InlineData("fr", "Tableau de bord")]
    [InlineData("pt-BR", "Painel")]
    [InlineData("ja", "ダッシュボード")]
    [InlineData("zh-Hans", "仪表板")]
    public void UiText_resolves_compiled_satellite_assemblies_for_all_tier1_locales(string cultureCode, string expectedDashboard)
    {
        var previous = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(cultureCode);
            Assert.Equal(expectedDashboard, UiText.L("Nav.Dashboard"));
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Theory]
    [InlineData("en-US", "PC service report", "Hardware QA Certificate")]
    [InlineData("es", "Informe de servicio de PC", "Certificado de QA de Hardware")]
    [InlineData("de", "PC-Servicebericht", "Hardware-QA-Zertifikat")]
    [InlineData("fr", "Rapport d'intervention PC", "Certificat QA Matériel")]
    [InlineData("pt-BR", "Relatório de serviço do PC", "Certificado de QA de Hardware")]
    [InlineData("ja", "PC サービスレポート", "ハードウェア QA 証明書")]
    [InlineData("zh-Hans", "电脑服务报告", "硬件质量保证证书")]
    public void CoreText_and_html_reports_localize_for_all_tier1_locales(string cultureCode, string expectedReportTitle, string expectedCertTitle)
    {
        var previous = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(cultureCode);
            Assert.Equal(expectedReportTitle, CoreText.L("Report.Title"));
            Assert.Equal(expectedCertTitle, CoreText.L("Cert.Title"));

            var wfState = new RemotePCDiagnostics.Core.Workflow.WorkflowState
            {
                Machine = "BENCH-PC",
                Stage = RemotePCDiagnostics.Core.Workflow.WorkflowStage.Done,
            };
            var reportHtml = RemotePCDiagnostics.Core.Workflow.ClientReport.Build(
                wfState, null, null,
                new RemotePCDiagnostics.Core.Benchmarks.BenchmarkComparison([], null, []),
                DateTimeOffset.UtcNow);
            Assert.Contains($"<html lang=\"{cultureCode}\">", reportHtml);
            Assert.Contains(expectedReportTitle, System.Net.WebUtility.HtmlDecode(reportHtml));

            var certSnap = new RemotePCDiagnostics.Core.Workflow.HardwareQaSnapshot(
                CertificateId: "QA-1234",
                VerificationHash: new string('a', 64),
                QrPayload: "https://example.com/v/QA-1234",
                Generated: DateTimeOffset.UtcNow,
                MachineName: "BENCH-PC",
                ManufacturerModel: "ThinkPad T14",
                SerialNumber: "SN123",
                Processor: "Ryzen 7",
                Memory: "32 GB",
                Storage: "1 TB NVMe",
                OperatingSystem: "Windows 11",
                Verdict: RemotePCDiagnostics.Core.Workflow.HardwareQaVerdict.CertifiedPass,
                Items: []);
            var certHtml = RemotePCDiagnostics.Core.Workflow.HardwareQaCertificate.BuildHtml(certSnap);
            Assert.Contains($"<html lang=\"{cultureCode}\">", certHtml);
            Assert.Contains(expectedCertTitle, System.Net.WebUtility.HtmlDecode(certHtml));
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Theory]
    [InlineData("Der Windows-Ressourcenschutz hat keine Integritätsverletzungen gefunden.", DiagnosticStatus.Ok)]
    [InlineData("Protección de recursos de Windows no encontró ninguna infracción de integridad.", DiagnosticStatus.Ok)]
    [InlineData("La Protection des ressources Windows n'a trouvé aucune violation d'intégrité.", DiagnosticStatus.Ok)]
    [InlineData("A Proteção de Recursos do Windows não encontrou nenhuma violação de integridade.", DiagnosticStatus.Ok)]
    [InlineData("Windows リソース保護は、整合性違反を検出しませんでした。", DiagnosticStatus.Ok)]
    [InlineData("Windows 资源保护未找到任何完整性冲突。", DiagnosticStatus.Ok)]
    [InlineData("Der Windows-Ressourcenschutz hat Integritätsverletzungen gefunden.", DiagnosticStatus.Warning)]
    [InlineData("Windows リソース保護により、整合性違反が検出されました。", DiagnosticStatus.Warning)]
    [InlineData("Windows 资源保护发现了完整性冲突。", DiagnosticStatus.Warning)]
    [InlineData("Windows 资源保护找到了损坏文件但无法修复其中某些文件。", DiagnosticStatus.Warning)]
    public async Task SfcVerifyOnlyModule_classifies_tier1_localized_windows_output(string stdout, DiagnosticStatus expected)
    {
        var launcher = new FakeCommandLauncher(new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, stdout, ""));
        var mod = new RemotePCDiagnostics.Core.Areas.SfcVerifyOnlyModule(new RemotePCDiagnostics.Core.Areas.SystemCommandRunner(launcher, isProcessElevated: () => true));
        var result = await mod.RefreshAsync(null);
        Assert.Equal(expected, result.Status);
    }

    [Theory]
    [InlineData("Es wurde keine Komponentenspeicherbeschädigung erkannt.", DiagnosticStatus.Ok)]
    [InlineData("No se detectaron daños en el almacén de componentes.", DiagnosticStatus.Ok)]
    [InlineData("Aucun endommagement du magasin de composants n'a été détecté.", DiagnosticStatus.Ok)]
    [InlineData("Nenhuma corrupção do repositório de componentes detectada.", DiagnosticStatus.Ok)]
    [InlineData("コンポーネント ストアの破損は検出されませんでした。", DiagnosticStatus.Ok)]
    [InlineData("未检测到组件存储损坏。", DiagnosticStatus.Ok)]
    [InlineData("Der Komponentenspeicher kann repariert werden.", DiagnosticStatus.Warning)]
    [InlineData("コンポーネント ストアは修復できます。", DiagnosticStatus.Warning)]
    [InlineData("组件存储可以修复。", DiagnosticStatus.Warning)]
    [InlineData("无法修复组件存储。", DiagnosticStatus.Warning)]
    public async Task DismScanHealthModule_classifies_tier1_localized_windows_output(string stdout, DiagnosticStatus expected)
    {
        var launcher = new FakeCommandLauncher(new RemotePCDiagnostics.Core.Osquery.ProcessResult(0, stdout, ""));
        var mod = new RemotePCDiagnostics.Core.Areas.DismScanHealthModule(new RemotePCDiagnostics.Core.Areas.SystemCommandRunner(launcher, isProcessElevated: () => true));
        var result = await mod.RefreshAsync(null);
        Assert.Equal(expected, result.Status);
    }

    private sealed class FakeCommandLauncher(RemotePCDiagnostics.Core.Osquery.ProcessResult result) : RemotePCDiagnostics.Core.Osquery.IProcessLauncher
    {
        public Task<RemotePCDiagnostics.Core.Osquery.ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken) =>
            Task.FromResult(result);
    }

    [Fact]
    public void All_resx_files_have_complete_tier1_translations_and_matching_placeholders()
    {
        var repoRoot = FindRepoRoot();
        var srcRoot = Path.Combine(repoRoot, "src");
        var neutralFiles = Directory.EnumerateFiles(srcRoot, "*.resx", SearchOption.AllDirectories)
            .Where(path => !IsSatelliteResx(path))
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToList();

        Assert.NotEmpty(neutralFiles);

        foreach (var neutralPath in neutralFiles)
        {
            var neutral = LoadResx(neutralPath);
            Assert.NotEmpty(neutral);

            var dir = Path.GetDirectoryName(neutralPath)!;
            var baseName = Path.GetFileNameWithoutExtension(neutralPath);

            foreach (var code in Tier1SatelliteCodes)
            {
                var satPath = Path.Combine(dir, $"{baseName}.{code}.resx");
                Assert.True(File.Exists(satPath), $"Missing Tier 1 satellite resource file: {satPath}");

                var sat = LoadResx(satPath);
                var missing = neutral.Keys.Except(sat.Keys, StringComparer.Ordinal).ToList();
                var extra = sat.Keys.Except(neutral.Keys, StringComparer.Ordinal).ToList();
                Assert.True(missing.Count == 0, $"{Path.GetFileName(satPath)} is missing keys: {string.Join(", ", missing)}");
                Assert.True(extra.Count == 0, $"{Path.GetFileName(satPath)} has orphan keys: {string.Join(", ", extra)}");

                foreach (var (key, enValue) in neutral)
                {
                    var trValue = sat[key];
                    Assert.False(string.IsNullOrWhiteSpace(trValue), $"{Path.GetFileName(satPath)} key '{key}' is empty.");
                    Assert.DoesNotContain("TODO", trValue, StringComparison.Ordinal);

                    var enPlaceholders = ExtractPlaceholders(enValue);
                    var trPlaceholders = ExtractPlaceholders(trValue);
                    Assert.Equal(enPlaceholders, trPlaceholders);
                }
            }
        }
    }

    /// <summary>23 tests had a translated name nobody used: the module returned its English name directly, so a German PC showed "CPU stress test".</summary>
    [Fact]
    public void A_module_with_a_translated_name_shows_it()
    {
        var src = Path.Combine(FindRepoRoot(), "src");
        var names = LoadResx(Path.Combine(src, "RemotePCDiagnostics.Core", "Resources", "CoreStrings.resx"))
            .Where(r => r.Key.StartsWith("Module.", StringComparison.Ordinal)).Select(r => r.Value).ToHashSet(StringComparer.Ordinal);
        const string englishOnly = "string DisplayName => \"";
        var separator = Path.DirectorySeparatorChar;
        var untranslated = Directory.EnumerateFiles(src, "*Module.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{separator}obj{separator}", StringComparison.Ordinal) && !f.Contains($"{separator}Linux{separator}", StringComparison.Ordinal))
            .SelectMany(File.ReadLines, (file, line) => (File: Path.GetFileName(file), Start: line.IndexOf(englishOnly, StringComparison.Ordinal), Line: line))
            .Where(l => l.Start >= 0 && names.Contains(l.Line[(l.Start + englishOnly.Length)..].Split('"')[0]))
            .Select(l => l.File).ToList();
        Assert.Empty(untranslated);
    }

    [Fact]
    public void AppxManifest_template_declares_all_tier1_languages()
    {
        var manifestPath = Path.Combine(FindRepoRoot(), "msix", "AppxManifest.template.xml");
        var doc = XDocument.Load(manifestPath);
        var declared = doc.Descendants()
            .Where(e => e.Name.LocalName == "Resource")
            .Select(e => e.Attribute("Language")?.Value)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => v!.ToLowerInvariant())
            .ToHashSet(StringComparer.Ordinal);

        foreach (var expected in new[] { "en-us", "es", "de", "fr", "pt-br", "ja", "zh-hans" })
            Assert.Contains(expected, declared);
    }

    [Fact]
    public void DirectoryBuildProps_declares_all_tier1_satellite_languages()
    {
        var propsPath = Path.Combine(FindRepoRoot(), "Directory.Build.props");
        var doc = XDocument.Load(propsPath);
        var raw = doc.Descendants("SatelliteResourceLanguages").FirstOrDefault()?.Value ?? "";
        var declared = raw.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        Assert.Contains("en", declared);
        foreach (var code in Tier1SatelliteCodes)
            Assert.Contains(code, declared);
    }

    [Fact]
    public void ZhHans_localizes_reports_certificates_benchmarks_and_relay_pages()
    {
        var previous = CultureInfo.CurrentUICulture;
        var previousDefault = CultureInfo.DefaultThreadCurrentUICulture;
        try
        {
            SupportedLanguages.Apply("zh-Hans");
            Assert.Equal("启动时间", RemotePCDiagnostics.Core.Benchmarks.Benchmarks.Info(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.BootTime).Title);
            Assert.Equal("可撤销", RemotePCDiagnostics.Core.Workflow.ReportItems.Label(RemotePCDiagnostics.Core.Workflow.ReportTag.Undoable));
            Assert.Equal("硬件与健康状态", RemotePCDiagnostics.Core.Workflow.HardwareQaCertificate.GroupLabelFor("battery"));
            Assert.Equal("电池健康状态", AreaDisplayText.CardTitle("Battery health"));
            Assert.Equal("驱动程序与设备", RemotePCDiagnostics.Core.Workflow.FixCatalog.LocalizedArea("Drivers & devices"));
            Assert.Equal("状态", AreaDisplayText.Column("Status"));
            Assert.Equal("清理临时文件", AreaDisplayText.ActionLabel("Clean temp files"));
            Assert.Equal("预计电池健康度", AreaDisplayText.RowLabel("Estimated battery health"));

            var relayUri = new Uri("https://relay.example.com:443");
            var unreachableHtml = RemotePCDiagnostics.Core.Session.RemoteLinkInfo.UnreachableHtml(relayUri);
            Assert.Contains("lang='zh-Hans'", unreachableHtml);
            Assert.Contains("远程会话未连接", System.Net.WebUtility.HtmlDecode(unreachableHtml));

            var deniedHtml = RemotePCDiagnostics.Core.Session.RemoteSessionHealth.BuildShopRelayDeniedHtml(
                relayUri, "demo-shop", RemotePCDiagnostics.Core.Session.RemoteRelayIssueKind.GroupInactive);
            Assert.Contains("lang=\"zh-Hans\"", deniedHtml);
            Assert.Contains("未激活", System.Net.WebUtility.HtmlDecode(deniedHtml));

            var wfState = new RemotePCDiagnostics.Core.Workflow.WorkflowState
            {
                Machine = "BENCH-PC",
                Stage = RemotePCDiagnostics.Core.Workflow.WorkflowStage.Done,
            };
            var reportHtml = RemotePCDiagnostics.Core.Workflow.ClientReport.Build(
                wfState, null, null,
                new RemotePCDiagnostics.Core.Benchmarks.BenchmarkComparison([], null, []),
                DateTimeOffset.UtcNow);
            var reportText = System.Net.WebUtility.HtmlDecode(reportHtml);
            Assert.Contains("前后对比", reportText);
            Assert.Contains("已应用的改进", reportText);

            var certSnap = new RemotePCDiagnostics.Core.Workflow.HardwareQaSnapshot(
                CertificateId: "QA-1234",
                VerificationHash: new string('a', 64),
                QrPayload: "https://example.com/v/QA-1234",
                Generated: DateTimeOffset.UtcNow,
                MachineName: "BENCH-PC",
                ManufacturerModel: "ThinkPad T14",
                SerialNumber: "SN123",
                Processor: "Ryzen 7",
                Memory: "32 GB",
                Storage: "1 TB NVMe",
                OperatingSystem: "Windows 11",
                Verdict: RemotePCDiagnostics.Core.Workflow.HardwareQaVerdict.CertifiedPass,
                Items: [new("battery", "电池与电源健康", DiagnosticStatus.Ok, "OK", Group: "硬件与健康状态")]);
            var certText = System.Net.WebUtility.HtmlDecode(RemotePCDiagnostics.Core.Workflow.HardwareQaCertificate.BuildHtml(certSnap));
            Assert.Contains("系统型号", certText);
            Assert.Contains("子系统", certText);
            Assert.Contains("通过", certText);
        }
        finally
        {
            SupportedLanguages.ResetActiveCultureForTests();
            CultureInfo.DefaultThreadCurrentUICulture = previousDefault;
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public void After_the_restart_results_no_longer_ask_for_one()
    {
        try
        {
            SupportedLanguages.Apply("de");
            var restart = CoreText.L("Fix.Outcome.RestartToFinish");
            var done = WorkflowService.AfterRestart(new FixOutcome("u", "Updates", true, "1 Windows-Update installiert (KB5072033). " + restart,
                Changes: [new FixChange(Guid.NewGuid(), "Updates: KB5072033 " + restart, UndoSupport.None)]));
            Assert.Equal("1 Windows-Update installiert (KB5072033).", done.Message);
            Assert.Equal("Updates: KB5072033", Assert.Single(done.Changes!).Text);
            Assert.Equal($"Alte {OsTerminology.CurrentOsName}-Updatedateien bereinigt.",
                WorkflowService.AfterRestart(new FixOutcome("c", "Cleanup", true, CoreText.L("Fix.Outcome.ComponentStoreCleaned"))).Message);
        }
        finally { SupportedLanguages.Apply("en-US"); }
    }

    [Fact]
    public void Scan_reasons_and_undo_summaries_are_in_the_apps_language()
    {
        try
        {
            SupportedLanguages.Apply("de");
            Assert.StartsWith($"SFC wurde nicht ausgef\u00FChrt, weil {OsTerminology.CurrentOsName} mit einer anderen Reparatur oder einem Update besch\u00E4ftigt ist (zum Beispiel DISM",
                RemotePCDiagnostics.Core.Areas.SfcVerifyOnlyModule.NoResultReason("There is a servicing or repair operation in progress", 1));
            Assert.StartsWith("DISM wurde beendet, ohne etwas zu pr\u00FCfen (Code 5)", RemotePCDiagnostics.Core.Areas.DismScanHealthModule.NoResultReason("", 5));
            Assert.Equal("Nichts r\u00FCckg\u00E4ngig zu machen.", new UndoAllResult([]).Summary);
        }
        finally { SupportedLanguages.Apply("en-US"); }
    }

    [Fact]
    public void Service_report_benchmarks_hardware_fixes_and_changelog_localize_in_german()
    {
        var previous = CultureInfo.CurrentUICulture;
        var previousDefault = CultureInfo.DefaultThreadCurrentUICulture;
        try
        {
            SupportedLanguages.Apply("de-DE");

            // Bucket 1: Hardware summary
            var hwInv = new RemotePCDiagnostics.Core.Osquery.HardwareInventory(
                System: new("SELECT * FROM system_info;", [new("RPCDWIN11DE", "RPCDWIN11DE", "", "Microsoft Corporation", "Virtual Machine", "", "", "", "", "", "", "Snapdragon X Elite", "", 4, 4, 1, 4L * 1024 * 1024 * 1024)], null),
                Cpus: new("SELECT * FROM cpu_info;", [new("CPU0", "Snapdragon X Elite", "Qualcomm", "", "", 4, 4, 3000, 3000, 10, "64")], null),
                Memory: new("SELECT * FROM memory_devices;", [], null),
                Disks: new("SELECT * FROM disk_info;", [new(0, "0", "NVMe", "NVMe", "NVMe", "NVMe", "SN1", "", 60L * 1024 * 1024 * 1024, 1)], null));
            var hwSummary = hwInv.FriendlySummary();
            Assert.Contains("Arbeitsspeicher", hwSummary);
            Assert.Contains("1 Laufwerk", hwSummary);
            Assert.DoesNotContain("memory", hwSummary, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("drive", hwSummary, StringComparison.OrdinalIgnoreCase);

            // Bucket 1: Benchmark deltas, boot breakdown, uncertain note, Speedometer detail
            var bootDetailBefore = RemotePCDiagnostics.Core.Benchmarks.BootRecord.Breakdown([
                new(DateTimeOffset.UtcNow, 51.6, 21.3, 30.3),
            ]);
            var bootDetailAfter = RemotePCDiagnostics.Core.Benchmarks.BootRecord.Breakdown([
                new(DateTimeOffset.UtcNow, 27.9, 14.8, 13.1),
            ]);
            Assert.Contains("bis zum Desktop", bootDetailBefore);
            Assert.Contains("Beruhigung nach Anmeldung", bootDetailBefore);

            var speedoDetail = new RemotePCDiagnostics.Core.Benchmarks.SpeedometerResult(
                28.4, "edge", "Microsoft Edge", "159.0", 1.83).FormatDetail();
            Assert.Contains("sauberes Profil", speedoDetail);
            Assert.DoesNotContain("clean profile", speedoDetail!, StringComparison.OrdinalIgnoreCase);

            var beforeRun = new RemotePCDiagnostics.Core.Benchmarks.BenchmarkRun(
                RemotePCDiagnostics.Core.Benchmarks.BenchmarkPhase.Before,
                DateTimeOffset.UtcNow.AddMinutes(-10),
                new(false, 45),
                [
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.BootTime, [51.6], Detail: bootDetailBefore),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.ProgramStart, [300, 501, 900]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.BackgroundProcesses, [171]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.DiskFreeGb, [26.3]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.IdleCpu, [16.0]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.Paging, [588]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.Speedometer, [28.4], Detail: speedoDetail),
                ]);
            var afterRun = new RemotePCDiagnostics.Core.Benchmarks.BenchmarkRun(
                RemotePCDiagnostics.Core.Benchmarks.BenchmarkPhase.After,
                DateTimeOffset.UtcNow,
                new(false, 45),
                [
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.BootTime, [27.9], Detail: bootDetailAfter),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.ProgramStart, [200, 342, 600]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.BackgroundProcesses, [141]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.DiskFreeGb, [30.9]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.IdleCpu, [1.9]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.Paging, [43]),
                    new(RemotePCDiagnostics.Core.Benchmarks.BenchmarkKind.Speedometer, [27.4], Detail: speedoDetail),
                ]);
            var cmp = RemotePCDiagnostics.Core.Benchmarks.BenchmarkComparison.Build(beforeRun, afterRun);
            var wfState = new RemotePCDiagnostics.Core.Workflow.WorkflowState
            {
                Machine = "RPCDWIN11DE",
                HardwareSummary = hwSummary,
                Stage = RemotePCDiagnostics.Core.Workflow.WorkflowStage.Done,
            };
            var html = System.Net.WebUtility.HtmlDecode(
                RemotePCDiagnostics.Core.Workflow.ClientReport.Build(wfState, beforeRun, afterRun, cmp, DateTimeOffset.UtcNow));

            Assert.Contains("46% schneller", html);
            Assert.Contains("Vorher: bis zum Desktop", html);
            Assert.Contains("Bestätigung erforderlich", html);
            Assert.Contains("Vorher-Durchläufe schwankten um", html);
            Assert.Contains("30 weniger", html);
            Assert.Contains("+4.6 GB freigegeben", html);
            Assert.Contains("88% niedriger", html);
            Assert.Contains("93% weniger", html);
            Assert.Contains("sauberes Profil", html);
            Assert.DoesNotContain("faster", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("needs confirmation", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("until the desktop", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("fewer", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("GB freed", html, StringComparison.OrdinalIgnoreCase);

            // Bucket 2 & 3: Fix titles and outcomes
            var autoRun = RemotePCDiagnostics.Core.Security.SecurityFixes.Find(RemotePCDiagnostics.Core.Security.SecurityFixes.AutoRun)!;
            Assert.Equal("AutoRun deaktivieren", autoRun.ButtonText);
            Assert.Equal("AutoRun für alle Laufwerke deaktiviert.", autoRun.Done);

            var hvci = RemotePCDiagnostics.Core.Security.SecurityFixes.Find(RemotePCDiagnostics.Core.Security.SecurityFixes.Hvci)!;
            Assert.Equal("Speicherintegrität einschalten", hvci.ButtonText);
            Assert.Contains("Starten Sie den PC neu", hvci.Done);

            var startupPlan = RemotePCDiagnostics.Core.Startup.StartupFix.Plan(
                new(RemotePCDiagnostics.Core.Areas.RemediationKind.DisableStartupItem, "Disable", "app:OneDrive", "OneDrive"),
                "OneDrive", null);
            Assert.StartsWith("OneDrive startet automatisch", startupPlan.WhatItIs);
            Assert.Contains("Rückgängig", startupPlan.WhatWillHappen);
            Assert.Equal($"Autostart von OneDrive mit {OsTerminology.CurrentOsName} deaktivieren?", startupPlan.Title);

            Assert.Contains("beim nächsten Start", RemotePCDiagnostics.Core.Optimizations.MemoryFeedback.Describe(null, null, deferred: true));
            Assert.True(RemotePCDiagnostics.Core.Optimizations.MemoryFeedback.SaysWhen(
                CoreText.L("Fix.Outcome.SearchHighlightsOff") + " " + CoreText.L("Fix.Outcome.TakesFullEffectRestart")));
            Assert.Contains("Microsoft Store", RemotePCDiagnostics.Core.Optimizations.AppRemoval.StoreUndo);
            Assert.Contains("Rückgängig", RemotePCDiagnostics.Core.Optimizations.AppRemoval.StoreUndo);
            var (_, cleanupSummary, _) = RemotePCDiagnostics.Core.Areas.WindowsRepair.ParseCleanup("The operation completed successfully.", 0);
            Assert.Contains("Komponentenspeicher bereinigt", cleanupSummary);

            // Bucket 4: Change-log action summaries
            var spRecord = RemotePCDiagnostics.Core.Changes.ChangeRecord.New(
                RemotePCDiagnostics.Core.Changes.ChangeKind.SystemProtection, "C", "off",
                CoreText.L("Change.SystemProtectionOn", "C"), "tech");
            Assert.Equal("Computerschutz für C: aktiviert (vorher aus)", RemotePCDiagnostics.Core.Changes.Undoability.Describe(spRecord));

            var dnsRecord = RemotePCDiagnostics.Core.Changes.ChangeRecord.New(
                RemotePCDiagnostics.Core.Changes.ChangeKind.AdapterDns, "Ethernet", "",
                CoreText.L("Change.PublicDnsSet", "Ethernet"), "tech");
            Assert.Equal("Öffentlicher DNS auf Ethernet festgelegt (vorher automatisch)", RemotePCDiagnostics.Core.Changes.Undoability.Describe(dnsRecord));

            Assert.Equal("auf 1 gesetzt", RemotePCDiagnostics.Core.Changes.RegistryAllowlist.Describe(1));
            Assert.Equal("nicht festgelegt", RemotePCDiagnostics.Core.Changes.RegistryAllowlist.Describe(null));
            Assert.Equal("SysMain auf Manuell gesetzt (vorher Automatisch)",
                RemotePCDiagnostics.Core.Optimizations.MemorySuggestionService.ServiceLabel("SysMain", "Manual", "Automatic"));
            Assert.Contains("Geplante Aufgabe", RemotePCDiagnostics.Core.Optimizations.AppRemoval.TaskLabel(@"\Microsoft\XblGameSave\XblGameSaveTask"));
        }
        finally
        {
            SupportedLanguages.ResetActiveCultureForTests();
            CultureInfo.DefaultThreadCurrentUICulture = previousDefault;
            CultureInfo.CurrentUICulture = previous;
        }
    }

    private static bool IsSatelliteResx(string path)
    {
        var nameWithoutResx = Path.GetFileNameWithoutExtension(path);
        var ext = Path.GetExtension(nameWithoutResx);
        if (string.IsNullOrEmpty(ext)) return false;
        var candidate = ext.TrimStart('.');
        return SupportedLanguages.Normalize(candidate) is not null;
    }

    private static Dictionary<string, string> LoadResx(string path)
    {
        var doc = XDocument.Load(path);
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var data in doc.Root!.Elements("data"))
        {
            var key = data.Attribute("name")?.Value ?? "";
            var val = data.Element("value")?.Value ?? "";
            map[key] = val;
        }
        return map;
    }

    private static string[] ExtractPlaceholders(string text) =>
        PlaceholderRegex().Matches(text)
            .Select(m => m.Value)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(v => v, StringComparer.Ordinal)
            .ToArray();

    /// <summary>The Agent answers in Windows' language, which can differ from the app's.</summary>
    [Fact]
    public void A_message_is_recognized_in_every_language_whatever_the_app_uses()
    {
        try
        {
            foreach (var agent in SupportedLanguages.All)
            {
                SupportedLanguages.Apply(agent.Code);
                var message = "Setup: " + CoreText.L("Driver.HashMismatch");
                foreach (var app in SupportedLanguages.All)
                {
                    SupportedLanguages.Apply(app.Code);
                    Assert.True(CoreText.Says(message, "Driver.HashMismatch"), $"{agent.Code} message, {app.Code} app");
                }
            }
            Assert.False(CoreText.Says("The driver installer failed.", "Driver.HashMismatch"));
            Assert.False(CoreText.Says(null, "Driver.HashMismatch"));
        }
        finally { SupportedLanguages.Apply("en-US"); }
    }

    /// <summary>Texts a customer reads in the service report, and what Undo answers.</summary>
    [Fact]
    public void Repair_results_and_undo_texts_follow_the_language()
    {
        (string Name, Func<string> Text)[] texts =
        [
            ("store repaired", () => RemotePCDiagnostics.Core.Areas.WindowsRepair.ParseDism("The restore operation completed successfully.", 0).Summary),
            ("store repaired, restart", () => RemotePCDiagnostics.Core.Areas.WindowsRepair.ParseDism("The restore operation completed successfully.", 3010).Summary),
            ("SFC nothing to repair", () => RemotePCDiagnostics.Core.Areas.WindowsRepair.ParseSfc("", 0, ["[SR] Verify complete"]).Summary),
            ("startup area", () => FixCatalog.LocalizedArea("Startup apps")),
            ("security undo", () => CoreText.L("Undo.SettingBack")),
            ("DNS undo", () => CoreText.L("Undo.DnsAuto")),
            ("after the restart", () => CoreText.L("Repair.AfterRestart", "DISM")),
        ];
        var previous = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
            var english = texts.Select(t => t.Text()).ToArray();
            Assert.Contains("repair files fixed. No restart needed.", english[0]);
            foreach (var code in Tier1SatelliteCodes)
            {
                CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(code);
                for (var i = 0; i < texts.Length; i++)
                    Assert.True(texts[i].Text() != english[i], $"{code}: {texts[i].Name} is still English");
            }
        }
        finally { CultureInfo.CurrentUICulture = previous; }
    }

    [Fact]
    public async Task WithRequestCulture_isolates_concurrent_async_tasks_and_restores_process_culture()
    {
        var previous = CultureInfo.CurrentUICulture;
        var previousDefault = CultureInfo.DefaultThreadCurrentUICulture;
        try
        {
            SupportedLanguages.Apply("en-US");
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            var germanTask = Task.Run(async () =>
            {
                using (SupportedLanguages.WithRequestCulture("de"))
                {
                    await gate.Task;
                    return (SupportedLanguages.CurrentCode, CoreText.L("Report.Title"));
                }
            });

            var japaneseTask = Task.Run(async () =>
            {
                using (SupportedLanguages.WithRequestCulture("ja"))
                {
                    await gate.Task;
                    return (SupportedLanguages.CurrentCode, CoreText.L("Report.Title"));
                }
            });

            var backgroundTask = Task.Run(async () =>
            {
                await gate.Task;
                return (SupportedLanguages.CurrentCode, CoreText.L("Report.Title"));
            });

            gate.SetResult();
            var german = await germanTask;
            var japanese = await japaneseTask;
            var background = await backgroundTask;

            Assert.Equal(("de", "PC-Servicebericht"), german);
            Assert.Equal(("ja", "PC サービスレポート"), japanese);
            Assert.Equal(("en-US", "PC service report"), background);
            Assert.Equal("en-US", SupportedLanguages.CurrentCode);

            // Null or unrecognized language codes are no-ops and preserve the active culture.
            using (SupportedLanguages.WithRequestCulture(null))
                Assert.Equal("en-US", SupportedLanguages.CurrentCode);
            using (SupportedLanguages.WithRequestCulture("ko-KR"))
                Assert.Equal("en-US", SupportedLanguages.CurrentCode);
        }
        finally
        {
            SupportedLanguages.ResetActiveCultureForTests();
            CultureInfo.DefaultThreadCurrentUICulture = previousDefault;
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public void CoreText_Says_matches_all_seven_supported_languages()
    {
        var previous = CultureInfo.CurrentUICulture;
        var previousDefault = CultureInfo.DefaultThreadCurrentUICulture;
        try
        {
            SupportedLanguages.Apply("fr");
            foreach (var lang in SupportedLanguages.All)
            {
                using (SupportedLanguages.WithRequestCulture(lang.Code))
                {
                    var localized = CoreText.L("Report.Title");
                    using (SupportedLanguages.WithRequestCulture("en-US"))
                        Assert.True(CoreText.Says($"Prefix: {localized} (suffix)", "Report.Title"),
                            $"CoreText.Says should match '{lang.Code}' text '{localized}'.");
                }
            }

            Assert.False(CoreText.Says("Completely unrelated text", "Report.Title"));
            Assert.False(CoreText.Says(null, "Report.Title"));
        }
        finally
        {
            SupportedLanguages.ResetActiveCultureForTests();
            CultureInfo.DefaultThreadCurrentUICulture = previousDefault;
            CultureInfo.CurrentUICulture = previous;
        }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Directory.Build.props")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Could not locate repository root from " + AppContext.BaseDirectory);
    }

    [GeneratedRegex(@"\{\d+(?::[^}]+)?\}")]
    private static partial Regex PlaceholderRegex();
}

/// <summary>Some of these switch the language of the whole app, so they never run beside other tests.</summary>
[CollectionDefinition("Localization", DisableParallelization = true)]
public sealed class LocalizationCollection;
