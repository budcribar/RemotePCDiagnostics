using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests;

public class KeyboardLayoutTests
{
    [Theory]
    [InlineData("en-GB", "Lenovo", "IdeaPad Slim 5 16AHP11", "", "iso-uk-numpad")]
    [InlineData("de-DE", "LENOVO", "IdeaPad Slim 5 16IAH10", "", "iso-de-numpad")]
    [InlineData("de-CH", "LENOVO", "IdeaPad Slim 5 16IAH10", "", "iso-de-ch-numpad")]
    [InlineData("fr-FR", "Lenovo", "IdeaPad Slim 5 16ABR8", "", "iso-fr-numpad")]
    [InlineData("fr-CA", "", "", "", "iso-fr-ca")]
    [InlineData("fr-CH", "", "", "", "iso-fr-ch")]
    [InlineData("fr-BE", "", "", "", "iso-fr-be")]
    [InlineData("es", "", "", "", "iso-es")]
    [InlineData("es-ES", "", "", "", "iso-es")]
    [InlineData("es-MX", "", "", "", "iso-es-la")]
    [InlineData("pt-BR", "", "", "", "abnt2")]
    [InlineData("pt-PT", "", "", "", "iso-pt")]
    [InlineData("zh-Hans", "", "", "", "ansi-zh")]
    [InlineData("zh-CN", "Dell Inc.", "Latitude 5530", "", "ansi-zh-numpad")]
    [InlineData("en-US", "Dell Inc.", "Latitude 5530", "", "ansi-numpad")]
    [InlineData("en-US", "Dell Inc.", "Latitude 5440", "", "ansi")]
    [InlineData("en-US", "Dell Inc.", "Latitude E5530", "", "ansi")]
    [InlineData("en-US", "ASUSTeK COMPUTER INC.", "Vivobook M1502YA_M1502YA", "", "ansi-numpad")]
    [InlineData("en-US", "Hewlett-Packard", "HP Laptop 15-fc1001", "", "ansi-numpad")]
    [InlineData("en-US", "HP", "Victus 15-fb3001", "", "ansi-numpad")]
    [InlineData("en-US", "HP", "HP ProBook 450 15.6 inch G10", "", "ansi-numpad")]
    [InlineData("en-US", "HP", "HP Laptop 15-fc9000", "", "ansi")]
    [InlineData("en-US", "Acer", "Aspire A315-24P", "", "ansi-numpad")]
    [InlineData("en-US", "Unknown", "Aspire A315-24P", "", "ansi")]
    [InlineData("en-US", "Lenovo", "82R4", "LENOVO_MT_82R4", "ansi-numpad")]
    [InlineData("en-US", "Lenovo", "82R4", "82R4010NJP", "jis-numpad")]
    [InlineData("ja-JP", "Lenovo", "82R4002PUS", "", "ansi-numpad")]
    [InlineData("ja-JP", "", "", "", "jis")]
    public void Ranks_first_candidate_for_language_and_hardware(
        string language, string manufacturer, string model, string sku, string expected)
    {
        var candidates = KeyboardLayout.GetCandidates(language, manufacturer, model, sku);

        Assert.Equal(expected, candidates[0].Id);
        Assert.Equal(candidates.Count, candidates.Select(candidate => candidate.Id).Distinct().Count());
    }

    [Fact]
    public void Every_supported_language_has_tailored_layouts_with_unique_codes_and_expected_variant_keys()
    {
        foreach (var lang in SupportedLanguages.All)
        {
            var families = KeyboardLayout.FamiliesForLanguage(lang.Code);
            Assert.NotEmpty(families);

            var layouts = KeyboardLayout.GetCandidates(lang.Code, "", "", "");
            Assert.Equal(families.Count * 2, layouts.Count);

            foreach (var layout in layouts)
            {
                var codes = layout.Caps.Select(cap => cap.Code).ToHashSet();
                Assert.Equal(layout.Caps.Count, codes.Count);
                Assert.Contains("Enter", codes);
                var hasNumpad = layout.Id.EndsWith("-numpad", StringComparison.Ordinal);
                Assert.Equal(hasNumpad, codes.Contains("NumpadEnter"));
                var isIsoOrAbnt2 = layout.Id.StartsWith("iso-", StringComparison.Ordinal) || layout.Id.StartsWith("abnt2", StringComparison.Ordinal);
                Assert.Equal(isIsoOrAbnt2, codes.Contains("IntlBackslash"));
                Assert.Equal(layout.Id.StartsWith("jis", StringComparison.Ordinal), codes.Contains("IntlYen"));
                var hasIntlRo = layout.Id.StartsWith("jis", StringComparison.Ordinal) || layout.Id.StartsWith("abnt2", StringComparison.Ordinal);
                Assert.Equal(hasIntlRo, codes.Contains("IntlRo"));
            }
        }

        var german = KeyboardLayout.GetCandidates("de", "", "", "").Single(layout => layout.Id == "iso-de");
        Assert.Equal("Z", german.Caps.Single(cap => cap.Code == "KeyY").Label);
        Assert.Equal("Y", german.Caps.Single(cap => cap.Code == "KeyZ").Label);

        var spanish = KeyboardLayout.GetCandidates("es", "", "", "").Single(layout => layout.Id == "iso-es");
        Assert.Equal("Ñ", spanish.Caps.Single(cap => cap.Code == "Semicolon").Label);

        var abnt2 = KeyboardLayout.GetCandidates("pt-BR", "", "", "").Single(layout => layout.Id == "abnt2-numpad");
        Assert.Equal("Ç", abnt2.Caps.Single(cap => cap.Code == "Semicolon").Label);
        Assert.Equal("/", abnt2.Caps.Single(cap => cap.Code == "IntlRo").Label);
        Assert.Equal(",", abnt2.Caps.Single(cap => cap.Code == "NumpadDecimal").Label);

        var french = KeyboardLayout.GetCandidates("fr", "", "", "").Select(l => l.Id).ToHashSet();
        Assert.Contains("iso-fr", french);
        Assert.Contains("iso-fr-ca", french);
        Assert.Contains("iso-fr-ch", french);
        Assert.Contains("iso-fr-be", french);
    }
}
