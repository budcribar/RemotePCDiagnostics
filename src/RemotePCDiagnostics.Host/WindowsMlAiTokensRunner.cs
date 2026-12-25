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

    public async Task<IReadOnlyList<AiAcceleratorKind>> DetectAsync(CancellationToken ct)
    {
        if (!HasWindowsMl) return [];
        try
        {
            var npus = await Task.Run(npu.ListDevices, ct).WaitAsync(DetectionTimeout, ct).ConfigureAwait(false);
            if (npus.Count > 0) return [AiAcceleratorKind.Gpu, AiAcceleratorKind.Npu];
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log?.Warn($"[benchmark] NPU lookup failed, AI NPU test left out: {ex.Message}");
        }
        return [AiAcceleratorKind.Gpu];
    }

    public Task<AiTokensBenchmarkResult?> RunAsync(AiAcceleratorKind target, TimeSpan phaseBudget, CancellationToken ct) =>
        Task.Run(() => RunCore(target, phaseBudget, ct), ct);

    private AiTokensBenchmarkResult? RunCore(AiAcceleratorKind target, TimeSpan phaseBudget, CancellationToken ct)
    {
        if (!HasWindowsMl)
            return new AiTokensBenchmarkResult(target, Succeeded: false, Note: "Requires Windows 11 24H2 or newer (Windows ML).");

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
                return new AiTokensBenchmarkResult(target, Succeeded: false, Note: $"No Windows ML {label} execution provider found on this PC.");
            }

            var budgetMs = Math.Max(1000, (int)phaseBudget.TotalMilliseconds);
            string? lastError = null;

            foreach (var device in candidates)
            {
                ct.ThrowIfCancellationRequested();
                // Try FP16 first (standard LLM inference precision), then fall back to FP32 if an EP rejects FP16.
                foreach (var fp16 in new[] { true, false })
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        var prefillModel = OnnxLlmBlockBuilder.BuildDecoderLayer(
                            OnnxLlmBlockBuilder.DefaultHiddenSize,
                            OnnxLlmBlockBuilder.DefaultFfnSize,
                            OnnxLlmBlockBuilder.DefaultPrefillSeqLen,
                            fp16);
                        var decodeModel = OnnxLlmBlockBuilder.BuildDecoderLayer(
                            OnnxLlmBlockBuilder.DefaultHiddenSize,
                            OnnxLlmBlockBuilder.DefaultFfnSize,
                            OnnxLlmBlockBuilder.DefaultDecodeSeqLen,
                            fp16);

                        using var prefillSess = CreateSession(env, target, device, prefillModel);
                        var prefillTokPerSec = MeasureTokensPerSec(
                            prefillSess,
                            fp16,
                            OnnxLlmBlockBuilder.DefaultPrefillSeqLen,
                            OnnxLlmBlockBuilder.DefaultHiddenSize,
                            OnnxLlmBlockBuilder.DefaultVirtualLayers,
                            warmupRuns: 2,
                            budgetMs,
                            ct,
                            out var prefillMsPerLayer);

                        using var decodeSess = CreateSession(env, target, device, decodeModel);
                        var decodeTokPerSec = MeasureTokensPerSec(
                            decodeSess,
                            fp16,
                            OnnxLlmBlockBuilder.DefaultDecodeSeqLen,
                            OnnxLlmBlockBuilder.DefaultHiddenSize,
                            OnnxLlmBlockBuilder.DefaultVirtualLayers,
                            warmupRuns: 3,
                            budgetMs,
                            ct,
                            out var decodeMsPerLayer);

                        var prec = fp16 ? "FP16" : "FP32";
                        log?.Info($"[benchmark] AI {target} ({device.EpName}, {prec}): decode={decodeTokPerSec:0.0} tok/s ({decodeMsPerLayer:0.00} ms/layer), prefill={prefillTokPerSec:0.0} tok/s ({prefillMsPerLayer:0.00} ms/layer)");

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
                        lastError = $"{device.EpName} ({(fp16 ? "FP16" : "FP32")}): {ex.Message}";
                        log?.Warn($"[benchmark] AI {target} attempt failed: {lastError}");
                    }
                }
            }

            return new AiTokensBenchmarkResult(target, Succeeded: false, Note: lastError ?? "Windows ML could not run the AI token benchmark.");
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
        using var options = new SessionOptions();
        options.AddSessionConfigEntry("session.disable_cpu_ep_fallback", "1");
        if (string.Equals(device.EpName, "QNNExecutionProvider", StringComparison.OrdinalIgnoreCase))
        {
            // Prevent ORT's MatMulAddFusion from fusing 2D residual Adds into Gemm (which QNN FullyConnected rejects).
            options.GraphOptimizationLevel = GraphOptimizationLevel.ORT_DISABLE_ALL;
        }

        var epOpts = target == AiAcceleratorKind.Npu
            ? WindowsMlNpuRunner.StressProviderOptions(device.EpName)
            : [];

        if (epOpts.Count > 0)
        {
            try
            {
                options.AppendExecutionProvider(env, [device], epOpts);
                return new InferenceSession(model, options);
            }
            catch
            {
                // Fall back to default provider options below.
            }
        }

        using var fallbackOptions = new SessionOptions();
        fallbackOptions.AddSessionConfigEntry("session.disable_cpu_ep_fallback", "1");
        if (string.Equals(device.EpName, "QNNExecutionProvider", StringComparison.OrdinalIgnoreCase))
            fallbackOptions.GraphOptimizationLevel = GraphOptimizationLevel.ORT_DISABLE_ALL;
        fallbackOptions.AppendExecutionProvider(env, [device], new Dictionary<string, string>());
        return new InferenceSession(model, fallbackOptions);
    }

    private static double MeasureTokensPerSec(
        InferenceSession session,
        bool fp16,
        int seqLen,
        int hiddenSize,
        int layersPerToken,
        int warmupRuns,
        int budgetMs,
        CancellationToken ct,
        out double msPerLayer)
    {
        long[] shape = [seqLen, hiddenSize];
        using var runOptions = new RunOptions();
        OrtValue inputVal;
        if (fp16)
        {
            var data = new Float16[seqLen * hiddenSize];
            for (int i = 0; i < data.Length; i++)
                data[i] = (Float16)(((i % 31) - 15) * 0.01f);
            inputVal = OrtValue.CreateTensorValueFromMemory(data, shape);
        }
        else
        {
            var data = new float[seqLen * hiddenSize];
            for (int i = 0; i < data.Length; i++)
                data[i] = ((i % 31) - 15) * 0.01f;
            inputVal = OrtValue.CreateTensorValueFromMemory(data, shape);
        }

        using (inputVal)
        {
            var inputs = new Dictionary<string, OrtValue>(1) { ["X"] = inputVal };
            for (int i = 0; i < warmupRuns; i++)
            {
                ct.ThrowIfCancellationRequested();
                using var _ = session.Run(runOptions, inputs, session.OutputNames);
            }

            var sw = Stopwatch.StartNew();
            int runs = 0;
            while (sw.ElapsedMilliseconds < budgetMs || runs < layersPerToken)
            {
                ct.ThrowIfCancellationRequested();
                using var _ = session.Run(runOptions, inputs, session.OutputNames);
                runs++;
                if (sw.ElapsedMilliseconds > budgetMs * 2) break;
            }
            sw.Stop();

            msPerLayer = sw.Elapsed.TotalMilliseconds / Math.Max(1, runs);
            double tokensProcessed = (double)runs / layersPerToken * seqLen;
            return tokensProcessed / Math.Max(1e-6, sw.Elapsed.TotalSeconds);
        }
    }
}
