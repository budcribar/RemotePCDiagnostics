using System.Diagnostics;
using Microsoft.ML.OnnxRuntime;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Npu;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// Runs the synthetic LLM transformer-block tokens/sec benchmark on a Windows ML GPU or NPU execution provider
/// with CPU fallback strictly disabled.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.HardwareAccess]
internal sealed class WindowsMlAiTokensRunner(INpuIo npu, ILogger? log = null) : IAiTokensBenchmarkRunner
{
    /// <summary>Longest the NPU lookup may take before the NPU test is left out.</summary>
    private static readonly TimeSpan DetectionTimeout = TimeSpan.FromSeconds(20);

    /// <summary>Windows ML needs Windows 11 24H2.</summary>
    private static bool HasWindowsMl => OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100);

    private static bool IsSoftwareAdapter(DxCoreAdapterRow a) =>
        string.IsNullOrWhiteSpace(a.Description)
        || a.Description.Contains("Microsoft Basic Render", StringComparison.OrdinalIgnoreCase)
        || a.Description.Contains("Microsoft Basic Display", StringComparison.OrdinalIgnoreCase)
        || a.Description.Contains("WARP", StringComparison.OrdinalIgnoreCase);

    private bool HasHardwareGpu()
    {
        try
        {
            var adapters = DxCore.ListAdapters();
            var hw = adapters.Any(a => a.SupportsGraphics && !a.IsNpuHardwareType && !IsSoftwareAdapter(a));
            if (!hw)
                log?.Info($"[benchmark] AI GPU skipped: no hardware GPU adapter found (DXCore: {string.Join(", ", adapters.Select(a => a.Description))}).");
            return hw;
        }
        catch (Exception ex)
        {
            log?.Warn($"[benchmark] DXCore GPU check failed: {ex.Message}");
            return true;
        }
    }

    public async Task<IReadOnlyList<AiAcceleratorKind>> DetectAsync(CancellationToken ct)
    {
        if (!HasWindowsMl) return [];
        var found = new List<AiAcceleratorKind>(2);
        if (HasHardwareGpu()) found.Add(AiAcceleratorKind.Gpu);
        try
        {
            var npus = await Task.Run(npu.ListDevices, ct).WaitAsync(DetectionTimeout, ct).ConfigureAwait(false);
            if (npus.Count > 0) found.Add(AiAcceleratorKind.Npu);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log?.Warn($"[benchmark] NPU lookup failed, AI NPU test left out: {ex.Message}");
        }
        return found;
    }

    public Task<AiTokensBenchmarkResult?> RunAsync(AiAcceleratorKind target, TimeSpan phaseBudget, CancellationToken ct) =>
        Task.Run(() => RunCore(target, phaseBudget, ct), ct);

    private AiTokensBenchmarkResult? RunCore(AiAcceleratorKind target, TimeSpan phaseBudget, CancellationToken ct)
    {
        if (!HasWindowsMl)
            return new AiTokensBenchmarkResult(target, Succeeded: false, Note: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiTokens.RequiresWin11"));
        if (target == AiAcceleratorKind.Gpu && !HasHardwareGpu())
            return new AiTokensBenchmarkResult(target, Succeeded: false, Note: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiTokens.NoHardwareGpu"));

        ct.ThrowIfCancellationRequested();
        try
        {
            WindowsMlNpuRunner.EnsureCatalogRegistered(
                m => log?.Info(m),
                m => log?.Warn(m),
                ct);

            var env = OrtEnv.Instance();
            var wantType = target == AiAcceleratorKind.Npu ? OrtHardwareDeviceType.NPU : OrtHardwareDeviceType.GPU;
            var candidates = env.GetEpDevices()
                .Where(d => d.HardwareDevice.Type == wantType)
                .OrderBy(d => PriorityFor(target, d.EpName))
                .ToList();

            if (candidates.Count == 0)
            {
                var label = target == AiAcceleratorKind.Npu ? "NPU" : "GPU";
                return new AiTokensBenchmarkResult(target, Succeeded: false, Note: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiTokens.NoProvider", label));
            }

            var budgetMs = Math.Max(1000, (int)phaseBudget.TotalMilliseconds);
            string? lastError = null;

            foreach (var device in candidates)
            {
                ct.ThrowIfCancellationRequested();
                // Try realistic on-device LLM precisions first: INT4 (W4A16 MatMulNBits) -> INT8 (QDQ) -> FP16 -> FP32.
                foreach (var precision in new[] { AiTokensPrecision.Int4, AiTokensPrecision.Int8, AiTokensPrecision.Fp16, AiTokensPrecision.Fp32 })
                {
                    ct.ThrowIfCancellationRequested();
                    var prec = OnnxLlmBlockBuilder.PrecisionLabel(precision);
                    try
                    {
                        var layersPerGraph = OnnxLlmBlockBuilder.DefaultLayersPerGraph;
                        var fp16Activation = precision is AiTokensPrecision.Int4 or AiTokensPrecision.Fp16;
                        var prefillModel = OnnxLlmBlockBuilder.BuildDecoderBlock(
                            OnnxLlmBlockBuilder.DefaultHiddenSize,
                            OnnxLlmBlockBuilder.DefaultFfnSize,
                            OnnxLlmBlockBuilder.DefaultPrefillSeqLen,
                            precision,
                            layersPerGraph);
                        var decodeModel = OnnxLlmBlockBuilder.BuildDecoderBlock(
                            OnnxLlmBlockBuilder.DefaultHiddenSize,
                            OnnxLlmBlockBuilder.DefaultFfnSize,
                            OnnxLlmBlockBuilder.DefaultDecodeSeqLen,
                            precision,
                            layersPerGraph);

                        using var prefillSess = CreateSession(env, target, device, prefillModel);
                        var prefillTokPerSec = MeasureTokensPerSec(
                            prefillSess,
                            fp16Activation,
                            OnnxLlmBlockBuilder.DefaultPrefillSeqLen,
                            OnnxLlmBlockBuilder.DefaultHiddenSize,
                            layersPerGraph,
                            OnnxLlmBlockBuilder.DefaultVirtualLayers,
                            warmupRuns: 2,
                            budgetMs,
                            ct,
                            out var prefillMsPerLayer);

                        using var decodeSess = CreateSession(env, target, device, decodeModel);
                        var decodeTokPerSec = MeasureTokensPerSec(
                            decodeSess,
                            fp16Activation,
                            OnnxLlmBlockBuilder.DefaultDecodeSeqLen,
                            OnnxLlmBlockBuilder.DefaultHiddenSize,
                            layersPerGraph,
                            OnnxLlmBlockBuilder.DefaultVirtualLayers,
                            warmupRuns: 3,
                            budgetMs,
                            ct,
                            out var decodeMsPerLayer);

                        log?.Info($"[benchmark] AI {target} ({device.EpName}, {prec}, {layersPerGraph}L/call): decode={decodeTokPerSec:0.0} tok/s ({decodeMsPerLayer:0.00} ms/layer), prefill={prefillTokPerSec:0.0} tok/s ({prefillMsPerLayer:0.00} ms/layer)");

                        return new AiTokensBenchmarkResult(
                            target,
                            Succeeded: true,
                            DecodeTokensPerSec: decodeTokPerSec,
                            PrefillTokensPerSec: prefillTokPerSec,
                            DecodeMsPerLayer: decodeMsPerLayer,
                            PrefillMsPerLayer: prefillMsPerLayer,
                            Precision: prec,
                            ProviderName: device.EpName,
                            DeviceVendor: string.IsNullOrWhiteSpace(device.HardwareDevice.Vendor) ? null : device.HardwareDevice.Vendor,
                            DeviceId: $"{device.HardwareDevice.VendorId:X4}:{device.HardwareDevice.DeviceId:X4}");
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        lastError = $"{device.EpName} ({prec}): {ex.Message}";
                        log?.Warn($"[benchmark] AI {target} attempt failed: {lastError}");
                    }
                }
            }

            return new AiTokensBenchmarkResult(target, Succeeded: false, Note: lastError ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.AiTokens.RunFailed"));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            log?.Warn($"[benchmark] AI {target} benchmark failed: {ex.Message}");
            return new AiTokensBenchmarkResult(target, Succeeded: false, Note: ex.Message);
        }
    }

    private static int PriorityFor(AiAcceleratorKind target, string epName)
    {
        if (target == AiAcceleratorKind.Npu)
        {
            return epName switch
            {
                "QNNExecutionProvider" => 0,
                "VitisAIExecutionProvider" => 1,
                "OpenVINOExecutionProvider" => 2,
                _ => 10,
            };
        }
        // For GPU, DirectML is universally supported and fast to compile; QNN GPU / OpenVINO GPU are also strong.
        return epName switch
        {
            "DmlExecutionProvider" => 0,
            "QNNExecutionProvider" => 1,
            "OpenVINOExecutionProvider" => 2,
            _ => 10,
        };
    }

    private static InferenceSession CreateSession(OrtEnv env, AiAcceleratorKind target, OrtEpDevice device, byte[] model)
    {
        var isQnn = string.Equals(device.EpName, "QNNExecutionProvider", StringComparison.OrdinalIgnoreCase);

        // On QNN, keep basic graph optimizations while disabling only MatMulAddFusion (which fuses 2D residual Adds into Gemm),
        // and request burst clocks + maximum HTP graph finalization optimization. Fall back cleanly if any option is rejected.
        var attempts = new List<(GraphOptimizationLevel OptLevel, bool DisableMatMulAddFusion, Dictionary<string, string> EpOpts)>();
        if (target == AiAcceleratorKind.Npu && isQnn)
        {
            attempts.Add((GraphOptimizationLevel.ORT_ENABLE_BASIC, true, new()
            {
                ["htp_performance_mode"] = "burst",
                ["htp_graph_finalization_optimization_mode"] = "3",
            }));
            attempts.Add((GraphOptimizationLevel.ORT_DISABLE_ALL, false, WindowsMlNpuRunner.StressProviderOptions(device.EpName)));
            attempts.Add((GraphOptimizationLevel.ORT_DISABLE_ALL, false, new()));
        }
        else if (target == AiAcceleratorKind.Npu)
        {
            var epOpts = WindowsMlNpuRunner.StressProviderOptions(device.EpName);
            if (epOpts.Count > 0)
                attempts.Add((GraphOptimizationLevel.ORT_ENABLE_ALL, false, epOpts));
            attempts.Add((GraphOptimizationLevel.ORT_ENABLE_ALL, false, new()));
        }
        else
        {
            attempts.Add((isQnn ? GraphOptimizationLevel.ORT_ENABLE_BASIC : GraphOptimizationLevel.ORT_ENABLE_ALL, isQnn, new()));
            if (isQnn)
                attempts.Add((GraphOptimizationLevel.ORT_DISABLE_ALL, false, new()));
        }

        Exception? lastEx = null;
        foreach (var (optLevel, disableMatMulAddFusion, epOpts) in attempts)
        {
            try
            {
                using var options = new SessionOptions();
                options.AddSessionConfigEntry("session.disable_cpu_ep_fallback", "1");
                options.GraphOptimizationLevel = optLevel;
                if (disableMatMulAddFusion)
                    options.AddSessionConfigEntry("session.disabled_optimizers", "MatMulAddFusion");
                options.AppendExecutionProvider(env, [device], epOpts);
                return new InferenceSession(model, options);
            }
            catch (Exception ex)
            {
                lastEx = ex;
            }
        }

        throw lastEx ?? new InvalidOperationException($"Could not create Windows ML session for {device.EpName}.");
    }

    private static double MeasureTokensPerSec(
        InferenceSession session,
        bool fp16Activation,
        int seqLen,
        int hiddenSize,
        int layersPerGraph,
        int virtualLayers,
        int warmupRuns,
        int budgetMs,
        CancellationToken ct,
        out double msPerLayer)
    {
        long[] shape = [seqLen, hiddenSize];
        using var runOptions = new RunOptions();
        OrtValue inputVal;
        OrtValue outputVal;
        if (fp16Activation)
        {
            var inData = new Float16[seqLen * hiddenSize];
            for (int i = 0; i < inData.Length; i++)
                inData[i] = (Float16)(((i % 31) - 15) * 0.01f);
            var outData = new Float16[seqLen * hiddenSize];
            inputVal = OrtValue.CreateTensorValueFromMemory(inData, shape);
            outputVal = OrtValue.CreateTensorValueFromMemory(outData, shape);
        }
        else
        {
            var inData = new float[seqLen * hiddenSize];
            for (int i = 0; i < inData.Length; i++)
                inData[i] = ((i % 31) - 15) * 0.01f;
            var outData = new float[seqLen * hiddenSize];
            inputVal = OrtValue.CreateTensorValueFromMemory(inData, shape);
            outputVal = OrtValue.CreateTensorValueFromMemory(outData, shape);
        }

        using (inputVal)
        using (outputVal)
        {
            string[] inputNames = ["X"];
            OrtValue[] inputValues = [inputVal];
            string[] outputNames = ["Y"];
            OrtValue[] outputValues = [outputVal];

            for (int i = 0; i < warmupRuns; i++)
            {
                ct.ThrowIfCancellationRequested();
                session.Run(runOptions, inputNames, inputValues, outputNames, outputValues);
            }

            int minRuns = Math.Max(1, (virtualLayers + layersPerGraph - 1) / layersPerGraph);
            var sw = Stopwatch.StartNew();
            int runs = 0;
            while (sw.ElapsedMilliseconds < budgetMs || runs < minRuns)
            {
                ct.ThrowIfCancellationRequested();
                session.Run(runOptions, inputNames, inputValues, outputNames, outputValues);
                runs++;
                if (sw.ElapsedMilliseconds > budgetMs * 2) break;
            }
            sw.Stop();

            int layersProcessed = Math.Max(1, runs * layersPerGraph);
            msPerLayer = sw.Elapsed.TotalMilliseconds / layersProcessed;
            double tokensProcessed = (double)layersProcessed / virtualLayers * seqLen;
            return tokensProcessed / Math.Max(1e-6, sw.Elapsed.TotalSeconds);
        }
    }
}
