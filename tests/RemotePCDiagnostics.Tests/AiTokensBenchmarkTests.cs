using System.Text;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;

namespace RemotePCDiagnostics.Tests;

public sealed class AiTokensBenchmarkTests
{
    [Fact]
    public void OnnxLlmBlockBuilder_produces_deterministic_fp16_and_fp32_graphs()
    {
        var fp16a = OnnxLlmBlockBuilder.BuildDecoderLayer(hiddenSize: 16, ffnSize: 32, seqLen: 1, fp16: true);
        var fp16b = OnnxLlmBlockBuilder.BuildDecoderLayer(hiddenSize: 16, ffnSize: 32, seqLen: 1, fp16: true);
        var fp32 = OnnxLlmBlockBuilder.BuildDecoderLayer(hiddenSize: 16, ffnSize: 32, seqLen: 8, fp16: false);

        Assert.Equal(fp16a, fp16b);
        Assert.True(fp32.Length > fp16a.Length);
        var text = Encoding.ASCII.GetString(fp16a);
        Assert.Contains("llm_decoder_layer", text, StringComparison.Ordinal);
        Assert.Contains("MatMul", text, StringComparison.Ordinal);
        Assert.Contains("Wup", text, StringComparison.Ordinal);
        Assert.Contains("Wdown", text, StringComparison.Ordinal);
    }

    [Fact]
    public void OnnxLlmBlockBuilder_produces_quantized_multilayer_int4_and_int8_graphs()
    {
        var int4a = OnnxLlmBlockBuilder.BuildDecoderBlock(hiddenSize: 32, ffnSize: 64, seqLen: 1, AiTokensPrecision.Int4, layers: 4);
        var int4b = OnnxLlmBlockBuilder.BuildDecoderBlock(hiddenSize: 32, ffnSize: 64, seqLen: 1, AiTokensPrecision.Int4, layers: 4);
        var int8 = OnnxLlmBlockBuilder.BuildDecoderBlock(hiddenSize: 32, ffnSize: 64, seqLen: 1, AiTokensPrecision.Int8, layers: 4);
        var fp16 = OnnxLlmBlockBuilder.BuildDecoderBlock(hiddenSize: 32, ffnSize: 64, seqLen: 1, AiTokensPrecision.Fp16, layers: 4);

        Assert.Equal(int4a, int4b);
        Assert.True(int4a.Length < int8.Length);
        Assert.True(int8.Length < fp16.Length);

        var int4Text = Encoding.ASCII.GetString(int4a);
        Assert.Contains("llm_decoder_block_4L", int4Text, StringComparison.Ordinal);
        Assert.Contains("MatMulNBits", int4Text, StringComparison.Ordinal);
        Assert.Contains("com.microsoft", int4Text, StringComparison.Ordinal);
        Assert.Contains("L3_Wdown_q4", int4Text, StringComparison.Ordinal);

        var int8Text = Encoding.ASCII.GetString(int8);
        Assert.Contains("QuantizeLinear", int8Text, StringComparison.Ordinal);
        Assert.Contains("DequantizeLinear", int8Text, StringComparison.Ordinal);
        Assert.Contains("L3_Wdown_q8", int8Text, StringComparison.Ordinal);

        Assert.Equal("INT4", OnnxLlmBlockBuilder.PrecisionLabel(AiTokensPrecision.Int4));
        Assert.Equal("INT8", OnnxLlmBlockBuilder.PrecisionLabel(AiTokensPrecision.Int8));
        Assert.Equal("FP16", OnnxLlmBlockBuilder.PrecisionLabel(AiTokensPrecision.Fp16));
        Assert.Equal("FP32", OnnxLlmBlockBuilder.PrecisionLabel(AiTokensPrecision.Fp32));
    }

    [Fact]
    public async Task BenchmarkRunner_records_gpu_and_npu_tokens_and_upload_lists_them_without_weight()
    {
        var probes = new FakeAiProbes(
            gpu: new AiTokensBenchmarkResult(
                AiAcceleratorKind.Gpu,
                Succeeded: true,
                DecodeTokensPerSec: 55.7,
                PrefillTokensPerSec: 1140.2,
                DecodeMsPerLayer: 1.12,
                PrefillMsPerLayer: 7.02,
                Precision: "FP16",
                ProviderName: "DmlExecutionProvider"),
            npu: new AiTokensBenchmarkResult(
                AiAcceleratorKind.Npu,
                Succeeded: true,
                DecodeTokensPerSec: 60.1,
                PrefillTokensPerSec: 7016.7,
                DecodeMsPerLayer: 1.04,
                PrefillMsPerLayer: 1.14,
                Precision: "FP16",
                ProviderName: "QNNExecutionProvider",
                DeviceVendor: "Qualcomm"));

        var runner = new BenchmarkRunner(probes);
        var settings = new BenchmarkSettings
        {
            Enabled = [BenchmarkKind.AiGpuTokens, BenchmarkKind.AiNpuTokens],
            Runs = 1,
        };

        var run = await runner.RunAsync(BenchmarkPhase.Before, settings, beforeTime: null, progress: null, CancellationToken.None);

        Assert.True(run.Completed);
        var gpu = run.Get(BenchmarkKind.AiGpuTokens)!;
        var npu = run.Get(BenchmarkKind.AiNpuTokens)!;
        Assert.Equal(55.7, gpu.Median);
        Assert.Contains("Prefill 1140.2 tok/s", gpu.Detail);
        Assert.Contains("DmlExecutionProvider", gpu.Detail);
        Assert.Equal(60.1, npu.Median);
        Assert.Contains("Prefill 7016.7 tok/s", npu.Detail);
        Assert.Contains("QNNExecutionProvider (Qualcomm)", npu.Detail);

        var upload = BenchmarkUpload.Build(run, "machine-1", "OMNIBOOK", new BenchmarkHardware(Processor: "Snapdragon X Elite"));
        Assert.NotNull(upload);
        var upGpu = Assert.Single(upload!.Results, r => r.Kind == "AiGpuTokens");
        var upNpu = Assert.Single(upload.Results, r => r.Kind == "AiNpuTokens");
        Assert.Equal("tok/s", upGpu.Unit);
        Assert.False(upGpu.LowerIsBetter);
        Assert.Equal(0.0, upGpu.Weight);
        Assert.Equal("gpu|dmlexecutionprovider|fp16", upGpu.Comparable);
        Assert.Equal(55.7, upGpu.Value);
        Assert.Equal("tok/s", upNpu.Unit);
        Assert.Equal(0.0, upNpu.Weight);
        Assert.Equal("npu|fp16", upNpu.Comparable);
        Assert.Equal(60.1, upNpu.Value);
    }

    [Fact]
    public async Task BenchmarkRunner_handles_missing_npu_cleanly()
    {
        var probes = new FakeAiProbes(
            gpu: null,
            npu: new AiTokensBenchmarkResult(AiAcceleratorKind.Npu, Succeeded: false, Note: "No Windows ML NPU execution provider found on this PC."));
        var runner = new BenchmarkRunner(probes);
        var settings = new BenchmarkSettings { Enabled = [BenchmarkKind.AiNpuTokens], Runs = 1 };

        var run = await runner.RunAsync(BenchmarkPhase.Before, settings, beforeTime: null, progress: null, CancellationToken.None);

        var npu = run.Get(BenchmarkKind.AiNpuTokens)!;
        Assert.Null(npu.Median);
        Assert.Contains("No Windows ML NPU", npu.Note);
    }

    [Fact]
    public async Task Ai_tests_are_offered_only_where_they_can_run_and_a_tune_up_leaves_them_off()
    {
        var svc = new BenchmarkService(new BenchmarkRunner(new FakeAiProbes(null, null, AiAcceleratorKind.Gpu)), new MemoryStore());
        Assert.False(svc.IsKindAvailable(BenchmarkKind.AiGpuTokens));

        await svc.RefreshDeveloperEnvironmentAsync(TestContext.Current.CancellationToken);

        Assert.True(svc.IsKindAvailable(BenchmarkKind.AiGpuTokens));
        Assert.False(svc.IsKindAvailable(BenchmarkKind.AiNpuTokens));
        var npu = svc.TestChoices().Single(c => c.Id == nameof(BenchmarkKind.AiNpuTokens));
        Assert.False(npu.Available);
        Assert.Equal(BenchmarkTestRules.UnavailableReason, npu.Reason);
        var tuneUp = BenchmarkGoals.KindsFor(BenchmarkGoals.TuneUp, svc.AvailableBenchmarks.Select(b => b.Kind));
        Assert.DoesNotContain(tuneUp, Benchmarks.IsAiKind);
        Assert.Contains(BenchmarkKind.CpuMulti, tuneUp);
    }

    private static readonly AiTokensRunIdentity Dml16 = new(AiAcceleratorKind.Gpu, "DmlExecutionProvider", "FP16", "10DE:2684");

    private static BenchmarkDelta Compare(BenchmarkKind kind, double before, double after, AiTokensRunIdentity? b = null, AiTokensRunIdentity? a = null)
    {
        BenchmarkState saved = new(new BenchmarkSettings(),
            new(BenchmarkPhase.Before, DateTimeOffset.UtcNow, new(false, 45), [new(kind, [before], AiIdentity: b)]),
            new(BenchmarkPhase.After, DateTimeOffset.UtcNow, new(false, 45), [new(kind, [after], AiIdentity: a)]));
        var state = BenchmarkState.FromJson(saved.ToJson())!; // the identity survives a restart
        return Assert.Single(BenchmarkComparison.Build(state.Before, state.After).Deltas);
    }

    [Theory]
    [InlineData("DmlExecutionProvider", "FP32", "10DE:2684", "Different precision")]
    [InlineData("QNNExecutionProvider", "FP16", "10DE:2684", "Different Windows ML provider")]
    [InlineData("DmlExecutionProvider", "FP16", "8086:7D55", "different chip")]
    public void Runs_measured_differently_are_not_compared(string provider, string precision, string device, string reason)
    {
        var delta = Compare(BenchmarkKind.AiGpuTokens, 55.7, 28, Dml16, Dml16 with { Provider = provider, Precision = precision, DeviceId = device });
        Assert.Equal(BenchmarkVerdict.NotMeasured, delta.Verdict);
        Assert.Contains(reason, delta.Note);
    }

    [Fact]
    public void Changes_in_speed_tests_without_a_weight_read_as_a_percent()
    {
        Assert.Equal("10% faster", Compare(BenchmarkKind.AiGpuTokens, 50, 55, Dml16, Dml16).ChangeSummary);
        Assert.Equal("20% slower", Compare(BenchmarkKind.AiNpuTokens, 50, 40).ChangeSummary);
        Assert.Equal("25% faster", Compare(BenchmarkKind.DeveloperCSharp, 20, 15).ChangeSummary);
        Assert.Equal("9 fewer", Compare(BenchmarkKind.EnabledStartupApps, 20, 11).ChangeSummary);
    }

    [Fact]
    public async Task Probed_unavailable_ai_kinds_are_excluded_from_settings_enabled_and_test_choices()
    {
        var initial = new BenchmarkState(new BenchmarkSettings
        {
            Enabled = [BenchmarkKind.CpuMulti, BenchmarkKind.AiGpuTokens, BenchmarkKind.AiNpuTokens],
        });
        var svc = new BenchmarkService(new BenchmarkRunner(new FakeAiProbes(null, null, AiAcceleratorKind.Gpu)), new MemoryStore(initial));

        await svc.RefreshDeveloperEnvironmentAsync(TestContext.Current.CancellationToken);

        Assert.Contains(BenchmarkKind.AiGpuTokens, svc.Settings.Enabled);
        Assert.DoesNotContain(BenchmarkKind.AiNpuTokens, svc.Settings.Enabled);
        var npu = svc.TestChoices().Single(c => c.Id == nameof(BenchmarkKind.AiNpuTokens));
        Assert.False(npu.Available);
        Assert.False(npu.Enabled);
    }

    private sealed class MemoryStore(BenchmarkState? initial = null) : IBenchmarkStore
    {
        public BenchmarkState? Load() => initial;
        public void Save(BenchmarkState state) { }
    }

    private sealed class FakeAiProbes(AiTokensBenchmarkResult? gpu, AiTokensBenchmarkResult? npu, params AiAcceleratorKind[] detected) : IBenchmarkProbes
    {
        public Task<IReadOnlyList<AiAcceleratorKind>> DetectAiAcceleratorsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<AiAcceleratorKind>>(detected);
        public BenchmarkConditions ReadConditions() => new(false, 45);
        public Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<IdleSample?>(null);
        public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct) => Task.FromResult<double?>(null);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct) => Task.FromResult<double?>(null);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
        public Task<AiTokensBenchmarkResult?> RunAiTokensAsync(AiAcceleratorKind target, TimeSpan phaseBudget, CancellationToken ct) =>
            Task.FromResult(target == AiAcceleratorKind.Gpu ? gpu : npu);
    }
}
