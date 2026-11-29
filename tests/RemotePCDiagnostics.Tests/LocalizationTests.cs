using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.UI.Localization;

namespace RemotePCDiagnostics.Tests;

public sealed partial class LocalizationTests
{
    private static readonly string[] Tier1SatelliteCodes = ["es", "de", "fr", "pt-BR", "ja"];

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
        Assert.Equal("https://admin.remoteblazorwebview.com/upgrade",
            SupportedLanguages.AppendLangQuery("https://admin.remoteblazorwebview.com/upgrade", "en-US"));
        Assert.Equal("https://admin.remoteblazorwebview.com/upgrade?lang=de",
            SupportedLanguages.AppendLangQuery("https://admin.remoteblazorwebview.com/upgrade", "de"));
        Assert.Equal("https://admin.remoteblazorwebview.com/upgrade?plan=solo&lang=pt-BR",
            SupportedLanguages.AppendLangQuery("https://admin.remoteblazorwebview.com/upgrade?plan=solo", "pt-BR"));
    }

    [Theory]
    [InlineData("en-US", "Dashboard")]
    [InlineData("es", "Panel")]
    [InlineData("de", "Übersicht")]
    [InlineData("fr", "Tableau de bord")]
    [InlineData("pt-BR", "Painel")]
    [InlineData("ja", "ダッシュボード")]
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
                    Assert.DoesNotContain("TODO", trValue, StringComparison.OrdinalIgnoreCase);

                    var enPlaceholders = ExtractPlaceholders(enValue);
                    var trPlaceholders = ExtractPlaceholders(trValue);
                    Assert.Equal(enPlaceholders, trPlaceholders);
                }
            }
        }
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

        foreach (var expected in new[] { "en-us", "es", "de", "fr", "pt-br", "ja" })
            Assert.Contains(expected, declared);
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
