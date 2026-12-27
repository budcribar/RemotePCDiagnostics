using System.Diagnostics;
using Microsoft.ML.OnnxRuntime;
using Microsoft.Windows.AI.MachineLearning;
using RemotePCDiagnostics.Core.Npu;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// Runs the NPU matrix-multiply workload through Windows ML (ONNX Runtime + Windows-managed NPU Execution Providers):
/// Qualcomm Hexagon (<c>QNNExecutionProvider</c>), AMD Ryzen AI (<c>VitisAIExecutionProvider</c>), and
/// Intel AI Boost (<c>OpenVINOExecutionProvider</c>). Strictly pins execution to <see cref="OrtHardwareDeviceType.NPU"/>
/// with CPU fallback disabled so the workload is guaranteed to execute on the NPU.
/// </summary>
internal static class WindowsMlNpuRunner
{
    private static readonly SemaphoreSlim InitGate = new(1, 1);
    private static bool _catalogRegistered;

    public static NpuWorkloadResult? TryRunMatMul(
        NpuDevice device,
        NpuWorkloadRequest req,
        int n,
        Action<string> log,
        Action<string> logWarn,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100))
            return null;

        try
        {
            EnsureCatalogRegistered(log, logWarn, ct);

            var env = OrtEnv.Instance();
            var epDevices = env.GetEpDevices();
            var npuDevices = epDevices
                .Where(d => d.HardwareDevice.Type == OrtHardwareDeviceType.NPU)
                .ToList();

            log($"NpuTest/WinML: {epDevices.Count} EP device(s) total, {npuDevices.Count} NPU device(s): " +
                string.Join(", ", npuDevices.Select(d => $"{d.EpName} ({d.HardwareDevice.Vendor})")));

            if (npuDevices.Count == 0)
                return null;

            var selected = SelectDeviceForVendor(npuDevices, device.Vendor);
            var modelBytes = OnnxMatMulBuilder.BuildFloat32MatMul(n);

            using var session = CreateSession(env, selected, modelBytes, logWarn);
            long[] shape = [n, n];
            using var ortA = OrtValue.CreateTensorValueFromMemory(req.A, shape);
            using var ortB = OrtValue.CreateTensorValueFromMemory(req.B, shape);
            var inputs = new Dictionary<string, OrtValue>(2)
            {
                ["A"] = ortA,
                ["B"] = ortB,
            };
            using var runOptions = new RunOptions();

            var deadline = Stopwatch.StartNew();
            var firstSw = Stopwatch.StartNew();
            float[] output;
            using (var firstResults = session.Run(runOptions, inputs, session.OutputNames))
            {
                firstSw.Stop();
                var tensor = firstResults[0].GetTensorDataAsSpan<float>();
                if (tensor.Length != n * n)
                    throw new NpuDeviceException($"Windows ML returned {tensor.Length} floats instead of {n * n}.");
                output = tensor.ToArray();
            }

            double firstMs = firstSw.Elapsed.TotalMilliseconds;
            long equivalentIterations = 1;
            double totalComputeMs = firstMs;

            // Step 2: Sustained full-load stress loop: a chain of StressChain 1024x1024 MatMuls per call (~4 MB per tensor) with a
            // pre-allocated output buffer. A long chain keeps the NPU computing while the host converts and copies the inputs and
            // output, so the gaps between calls barely show.
            const int stressN = 1024;
            if (deadline.Elapsed < req.Budget && !ct.IsCancellationRequested)
            {
                bool ranHeavyStress = false;
                foreach (var stressChain in new[] { StressChain, FallbackStressChain })
                {
                    if (ct.IsCancellationRequested) break;
                    try
                    {
                        var stressModel = OnnxMatMulBuilder.BuildFloat32MatMul(stressN, stressChain);
                        using var stressSession = CreateSession(env, selected, stressModel, logWarn, forStressLoop: true);

                        var stressA = new float[stressN * stressN];
                        var stressB = new float[stressN * stressN];
                        var stressOut = new float[stressN * stressN];
                        // Small normalized values keep chained products well-conditioned (no Inf/NaN traps).
                        float scale = 1f / stressN;
                        for (int i = 0; i < stressA.Length; i++)
                        {
                            stressA[i] = ((i % 97) - 48) * scale;
                            stressB[i] = (((i * 7) % 89) - 44) * scale;
                        }

                        long[] stressShape = [stressN, stressN];
                        using var sOrtA = OrtValue.CreateTensorValueFromMemory(stressA, stressShape);
                        using var sOrtB = OrtValue.CreateTensorValueFromMemory(stressB, stressShape);
                        using var sOrtC = OrtValue.CreateTensorValueFromMemory(stressOut, stressShape);
                        string[] inNames = ["A", "B"];
                        OrtValue[] inVals = [sOrtA, sOrtB];
                        string[] outNames = ["C"];
                        OrtValue[] outVals = [sOrtC];

                        // One untimed warm-up call ensures the NPU DSP context and clocks are hot before the sustained loop begins.
                        stressSession.Run(runOptions, inNames, inVals, outNames, outVals);

                        long opsPerCall = stressChain * (long)(stressN / n) * (stressN / n) * (stressN / n);
                        var loopSw = Stopwatch.StartNew();
                        var nextReportMs = 400.0;
                        long heavyCalls = 0;
                        while (deadline.Elapsed < req.Budget)
                        {
                            ct.ThrowIfCancellationRequested();
                            stressSession.Run(runOptions, inNames, inVals, outNames, outVals);
                            heavyCalls++;
                            equivalentIterations += opsPerCall;
                            if (loopSw.Elapsed.TotalMilliseconds >= nextReportMs)
                            {
                                nextReportMs = loopSw.Elapsed.TotalMilliseconds + 400.0;
                                req.OnProgress?.Invoke(equivalentIterations, TimeSpan.FromMilliseconds(firstMs + loopSw.Elapsed.TotalMilliseconds));
                            }
                        }
                        loopSw.Stop();
                        if (heavyCalls > 0)
                        {
                            totalComputeMs += loopSw.Elapsed.TotalMilliseconds;
                            ranHeavyStress = true;
                            log($"NpuTest/WinML: heavy stress ({stressChain}x {stressN}x{stressN}) ran {heavyCalls} batches ({equivalentIterations} eq. {n}x{n} ops) in {loopSw.Elapsed.TotalSeconds:0.0}s");
                        }
                        break;
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                    catch (Exception ex)
                    {
                        logWarn($"NpuTest/WinML: heavy {stressChain}x {stressN}x{stressN} stress graph unavailable ({ex.Message}); trying fallback.");
                    }
                }

                if (!ranHeavyStress)
                {
                    var loopSw = Stopwatch.StartNew();
                    var nextReportMs = 400.0;
                    while (deadline.Elapsed < req.Budget)
                    {
                        ct.ThrowIfCancellationRequested();
                        using var results = session.Run(runOptions, inputs, session.OutputNames);
                        equivalentIterations++;
                        if (loopSw.Elapsed.TotalMilliseconds >= nextReportMs)
                        {
                            nextReportMs = loopSw.Elapsed.TotalMilliseconds + 400.0;
                            req.OnProgress?.Invoke(equivalentIterations, TimeSpan.FromMilliseconds(firstMs + loopSw.Elapsed.TotalMilliseconds));
                        }
                    }
                    loopSw.Stop();
                    totalComputeMs += loopSw.Elapsed.TotalMilliseconds;
                }
            }

            int reportedIterations = (int)Math.Min(int.MaxValue, equivalentIterations);
            double avgMs = totalComputeMs / Math.Max(1, equivalentIterations);

            var adapterLabel = string.IsNullOrWhiteSpace(selected.HardwareDevice.Vendor)
                ? $"Windows ML · {selected.EpName}"
                : $"Windows ML · {selected.EpName} ({selected.HardwareDevice.Vendor})";

            log($"NpuTest/WinML: {selected.EpName} completed {reportedIterations} eq. runs (first {firstMs:0.0} ms, avg {avgMs:0.000} ms)");
            return new NpuWorkloadResult(
                NpuWorkloadKind.MatMulComputeShader,
                output,
                firstMs,
                avgMs,
                reportedIterations,
                adapterLabel,
                Note: $"Windows ML ({selected.EpName})");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logWarn($"NpuTest/WinML: unavailable or failed ({ex.GetType().Name}: {ex.Message})");
            return null;
        }
    }

    /// <summary>MatMuls chained in one stress call (keeps NPU compute long relative to host/FastRPC dispatch overhead).</summary>
    internal const int StressChain = 64;
    private const int FallbackStressChain = 32;

    /// <summary>Provider options that keep the NPU at full clocks for the test. Qualcomm's QNN provider otherwise runs the Hexagon NPU
    /// in its default power mode, which left it about a third idle between calls. Other providers keep their defaults.</summary>
    internal static Dictionary<string, string> StressProviderOptions(string epName) =>
        string.Equals(epName, "QNNExecutionProvider", StringComparison.OrdinalIgnoreCase)
            ? new() { ["htp_performance_mode"] = "burst" }
            : [];

    /// <summary>Sustained-duty-cycle QNN HTP options for the stress loop: low FastRPC control latency, native FP16 execution,
    /// max graph finalization, and burst clocks. Falls back cleanly to <see cref="StressProviderOptions"/> if any option is refused.</summary>
    private static Dictionary<string, string> SustainedStressProviderOptions(string epName) =>
        string.Equals(epName, "QNNExecutionProvider", StringComparison.OrdinalIgnoreCase)
            ? new()
            {
                ["htp_performance_mode"] = "burst",
                ["htp_graph_finalization_optimization_mode"] = "3",
                ["enable_htp_fp16_precision"] = "1",
                ["rpc_control_latency"] = "10",
            }
            : [];

    /// <summary>A session pinned to the NPU (no CPU fallback), with <see cref="StressProviderOptions"/>; if the provider refuses those
    /// options, the session is made again with the provider's defaults.</summary>
    private static InferenceSession CreateSession(OrtEnv env, OrtEpDevice selected, byte[] model, Action<string> logWarn, bool forStressLoop = false)
    {
        if (forStressLoop)
        {
            var sustained = SustainedStressProviderOptions(selected.EpName);
            if (sustained.Count > 0)
            {
                try { return NewSession(env, selected, model, sustained); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logWarn($"NpuTest/WinML: {selected.EpName} refused sustained stress options ({ex.Message}); falling back to basic burst options.");
                }
            }
        }
        var options = StressProviderOptions(selected.EpName);
        if (options.Count > 0)
        {
            try { return NewSession(env, selected, model, options); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logWarn($"NpuTest/WinML: {selected.EpName} refused {string.Join(", ", options.Select(o => $"{o.Key}={o.Value}"))} ({ex.Message}); using its defaults.");
            }
        }
        return NewSession(env, selected, model, []);
    }

    private static InferenceSession NewSession(OrtEnv env, OrtEpDevice selected, byte[] model, Dictionary<string, string> providerOptions)
    {
        using var options = new SessionOptions();
        options.AddSessionConfigEntry("session.disable_cpu_ep_fallback", "1");
        options.AppendExecutionProvider(env, [selected], providerOptions);
        return new InferenceSession(model, options);
    }

    private static OrtEpDevice SelectDeviceForVendor(List<OrtEpDevice> npuDevices, string vendor)
    {
        var preferredEp = vendor switch
        {
            "Qualcomm" => "QNNExecutionProvider",
            "AMD" => "VitisAIExecutionProvider",
            "Intel" => "OpenVINOExecutionProvider",
            _ => null,
        };
        if (preferredEp is not null)
        {
            var match = npuDevices.FirstOrDefault(d => string.Equals(d.EpName, preferredEp, StringComparison.OrdinalIgnoreCase));
            if (match is not null) return match;
        }
        return npuDevices[0];
    }

    internal static void EnsureCatalogRegistered(Action<string> log, Action<string> logWarn, CancellationToken ct)
    {
        if (Volatile.Read(ref _catalogRegistered)) return;
        InitGate.Wait(ct);
        try
        {
            if (Volatile.Read(ref _catalogRegistered)) return;
            var catalog = ExecutionProviderCatalog.GetDefault();
            try
            {
                // Downloads & registers certified Windows ML execution providers (QNN, VitisAI, OpenVINO) on Windows 11 24H2+.
                var ensureTask = catalog.EnsureAndRegisterCertifiedAsync().AsTask(ct);
                if (!ensureTask.Wait(TimeSpan.FromSeconds(60), ct))
                    logWarn("NpuTest/WinML: EnsureAndRegisterCertifiedAsync timed out after 60s; trying already-installed providers.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logWarn($"NpuTest/WinML: EnsureAndRegisterCertifiedAsync failed ({ex.Message}); trying RegisterCertifiedAsync.");
                try { catalog.RegisterCertifiedAsync().AsTask(ct).Wait(TimeSpan.FromSeconds(15), ct); }
                catch (Exception ex2) when (ex2 is not OperationCanceledException)
                {
                    logWarn($"NpuTest/WinML: RegisterCertifiedAsync failed ({ex2.Message}).");
                }
            }
            Volatile.Write(ref _catalogRegistered, true);
            log("NpuTest/WinML: ExecutionProviderCatalog initialized.");
        }
        finally
        {
            InitGate.Release();
        }
    }
}
