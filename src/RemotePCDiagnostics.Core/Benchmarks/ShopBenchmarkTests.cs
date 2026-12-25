using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Core.Benchmarks;

/// <summary>The benchmark tests of the shop's test list (<see cref="BenchmarkTestList"/>) as the app's <see cref="BenchmarkKind"/>s.</summary>
public static class ShopBenchmarkTests
{
    public static IReadOnlyList<BenchmarkKind> Kinds(IEnumerable<string> testIds) =>
        BenchmarkTestList.Normalize(testIds).Select(Enum.Parse<BenchmarkKind>).ToList();

    /// <summary>The name the Benchmark page gives it.</summary>
    public static string Title(BenchmarkTestInfo test) => Benchmarks.Info(Enum.Parse<BenchmarkKind>(test.Id)).Title;
}
