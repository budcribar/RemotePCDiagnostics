using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace RemotePCDiagnostics.Core.Benchmarks;

/// <summary>Hardware target for the synthetic LLM tokens/sec benchmark.</summary>
public enum AiAcceleratorKind
{
    Gpu,
    Npu,
}

/// <summary>
/// Outcome of running the synthetic ~637M-param (16-layer) LLM transformer-block benchmark on a GPU or NPU via Windows ML.
/// <see cref="DecodeTokensPerSec"/> is the headline generation rate (1-token memory-bandwidth-bound step);
/// <see cref="PrefillTokensPerSec"/> is the prompt-processing rate (128-token compute-bound step).
/// </summary>
public sealed record AiTokensBenchmarkResult(
    AiAcceleratorKind Accelerator,
    bool Succeeded,
    double? DecodeTokensPerSec = null,
    double? PrefillTokensPerSec = null,
    double? DecodeMsPerLayer = null,
    double? PrefillMsPerLayer = null,
    string? Precision = null,
    string? ProviderName = null,
    string? DeviceVendor = null,
    string? Note = null,
    string? DeviceId = null)
{
    /// <summary>What produced the number, or null when nothing was measured.</summary>
    public AiTokensRunIdentity? ToIdentity() =>
        Succeeded && !string.IsNullOrWhiteSpace(ProviderName) && !string.IsNullOrWhiteSpace(Precision)
            ? new(Accelerator, ProviderName, Precision, DeviceId)
            : null;

    public string? FormatDetail()
    {
        if (!Succeeded || DecodeTokensPerSec is not { } decode)
            return Note;

        var parts = new List<string>();
        if (PrefillTokensPerSec is { } prefill)
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"Prefill {prefill:0.0} tok/s"));
        if (!string.IsNullOrWhiteSpace(Precision))
            parts.Add(Precision);
        if (!string.IsNullOrWhiteSpace(ProviderName))
            parts.Add(string.IsNullOrWhiteSpace(DeviceVendor) ? ProviderName : $"{ProviderName} ({DeviceVendor})");
        parts.Add("synthetic 16-layer block");
        return string.Join(" · ", parts);
    }
}

/// <summary>
/// What an AI tokens/sec number was measured with, saved with the result: the runner falls back to FP32 or another execution provider
/// when the first choice fails, and those numbers don't compare.
/// </summary>
/// <param name="DeviceId">The chip's vendor and device id ("vendor:device" in hex), or null when unknown.</param>
public sealed record AiTokensRunIdentity(AiAcceleratorKind Accelerator, string Provider, string Precision, string? DeviceId = null)
{
    /// <summary>
    /// Admin ranks a result only against uploads with the same key. Each NPU vendor has its own provider, so the provider is left out for
    /// NPUs (they could never be compared otherwise). GPUs normally all use DirectML, so another provider there means a fallback.
    /// </summary>
    public string ComparableKey => (Accelerator == AiAcceleratorKind.Npu
        ? string.Join('|', Accelerator, Precision)
        : string.Join('|', Accelerator, Provider, Precision)).ToLowerInvariant();

    /// <summary>Why a before and an after on one PC can't be compared, or null when they can.</summary>
    public static string? MismatchReason(AiTokensRunIdentity before, AiTokensRunIdentity after)
    {
        static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        if (!Same(before.Precision, after.Precision))
            return $"Different precision ({before.Precision} before vs {after.Precision} after), so the two can't be compared.";
        if (!Same(before.Provider, after.Provider))
            return $"Different Windows ML provider ({before.Provider} before vs {after.Provider} after), so the two can't be compared.";
        if (before.DeviceId is { } b && after.DeviceId is { } a && !Same(b, a))
            return "Measured on a different chip before and after, so the two can't be compared.";
        return null;
    }
}

/// <summary>Runs the synthetic LLM tokens/sec workload on a Windows ML GPU or NPU execution provider.</summary>
public interface IAiTokensBenchmarkRunner
{
    /// <summary>Which of the two tests this PC can run. Only looks at the PC: runs no model and downloads nothing.</summary>
    Task<IReadOnlyList<AiAcceleratorKind>> DetectAsync(CancellationToken ct);
    Task<AiTokensBenchmarkResult?> RunAsync(AiAcceleratorKind target, TimeSpan phaseBudget, CancellationToken ct);
}

/// <summary>
/// Builds a deterministic, spec-compliant in-memory ONNX (IR v8, opset 17) transformer decoder layer
/// (<c>H=2048, FFN=5632</c>, 4 attention projections + 2-layer MLP + residuals, ~39.8M params/layer;
/// 16 virtual layers = ~637M active params / ~1.22 GB FP16 weights read per token).
/// No external model files or downloads are required.
/// </summary>
public static class OnnxLlmBlockBuilder
{
    public const int DefaultHiddenSize = 2048;
    public const int DefaultFfnSize = 5632;
    public const int DefaultVirtualLayers = 16;
    public const int DefaultPrefillSeqLen = 128;
    public const int DefaultDecodeSeqLen = 1;

    private const long IrVersion = 8;
    private const long OpsetVersion = 17;
    private const int TensorDataTypeFloat = 1;
    private const int TensorDataTypeFloat16 = 10;

    /// <summary>
    /// Builds a single transformer decoder layer with weights embedded as ONNX initializers so they stay resident on GPU/NPU:
    /// Q/K/V/O attention projections (<c>[S, H] × [H, H]</c>) + residual + MLP Up/ReLU/Down (<c>[S, H] × [H, F] × [F, H]</c>) + residual.
    /// </summary>
    public static byte[] BuildDecoderLayer(int hiddenSize = DefaultHiddenSize, int ffnSize = DefaultFfnSize, int seqLen = DefaultDecodeSeqLen, bool fp16 = true)
    {
        if (hiddenSize <= 0) throw new ArgumentOutOfRangeException(nameof(hiddenSize));
        if (ffnSize <= 0) throw new ArgumentOutOfRangeException(nameof(ffnSize));
        if (seqLen <= 0) throw new ArgumentOutOfRangeException(nameof(seqLen));

        int elemType = fp16 ? TensorDataTypeFloat16 : TensorDataTypeFloat;
        var nodes = new List<byte[]>
        {
            Node("MatMul", ["X", "Wq"], ["Q"]),
            Node("MatMul", ["X", "Wk"], ["K"]),
            Node("MatMul", ["X", "Wv"], ["V"]),
            Node("Add", ["Q", "K"], ["QK"]),
            Node("Add", ["QK", "V"], ["QKV"]),
            Node("MatMul", ["QKV", "Wo"], ["O"]),
            Node("Add", ["X", "O"], ["R1"]),
            Node("MatMul", ["R1", "Wup"], ["U"]),
            Node("Relu", ["U"], ["U2"]),
            Node("MatMul", ["U2", "Wdown"], ["D"]),
            Node("Add", ["R1", "D"], ["Y"]),
        };

        var initializers = new List<byte[]>
        {
            WeightInitializer("Wq", hiddenSize, hiddenSize, fp16, seed: 1),
            WeightInitializer("Wk", hiddenSize, hiddenSize, fp16, seed: 2),
            WeightInitializer("Wv", hiddenSize, hiddenSize, fp16, seed: 3),
            WeightInitializer("Wo", hiddenSize, hiddenSize, fp16, seed: 4),
            WeightInitializer("Wup", hiddenSize, ffnSize, fp16, seed: 5),
            WeightInitializer("Wdown", ffnSize, hiddenSize, fp16, seed: 6),
        };

        var inputX = ValueInfo("X", seqLen, hiddenSize, elemType);
        var outputY = ValueInfo("Y", seqLen, hiddenSize, elemType);

        var graph = EncodeMessage(w =>
        {
            foreach (var node in nodes) WriteBytes(w, 1, node);
            WriteString(w, 2, "llm_decoder_layer");
            foreach (var init in initializers) WriteBytes(w, 5, init);
            WriteBytes(w, 11, inputX);
            WriteBytes(w, 12, outputY);
        });

        var opset = EncodeMessage(w =>
        {
            WriteString(w, 1, "");
            WriteVarintField(w, 2, OpsetVersion);
        });

        return EncodeMessage(w =>
        {
            WriteVarintField(w, 1, IrVersion);
            WriteBytes(w, 7, graph);
            WriteBytes(w, 8, opset);
        });
    }

    private static byte[] Node(string opType, string[] inputs, string[] outputs) => EncodeMessage(w =>
    {
        foreach (var i in inputs) WriteString(w, 1, i);
        foreach (var o in outputs) WriteString(w, 2, o);
        WriteString(w, 4, opType);
    });

    private static byte[] WeightInitializer(string name, int rows, int cols, bool fp16, int seed)
    {
        int count = rows * cols;
        float scale = 1f / MathF.Sqrt(rows);
        byte[] raw;
        if (fp16)
        {
            raw = new byte[count * 2];
            for (int i = 0; i < count; i++)
            {
                float v = ((((i * 37 + seed * 13) % 97) - 48) / 48f) * scale;
                BinaryPrimitives.WriteHalfLittleEndian(raw.AsSpan(i * 2, 2), (Half)v);
            }
        }
        else
        {
            raw = new byte[count * 4];
            for (int i = 0; i < count; i++)
            {
                float v = ((((i * 37 + seed * 13) % 97) - 48) / 48f) * scale;
                BinaryPrimitives.WriteSingleLittleEndian(raw.AsSpan(i * 4, 4), v);
            }
        }

        return EncodeMessage(w =>
        {
            WriteVarintField(w, 1, rows);
            WriteVarintField(w, 1, cols);
            WriteVarintField(w, 2, fp16 ? TensorDataTypeFloat16 : TensorDataTypeFloat);
            WriteString(w, 8, name);
            WriteBytes(w, 9, raw);
        });
    }

    private static byte[] ValueInfo(string name, int d0, int d1, int elemType)
    {
        var dim0 = EncodeMessage(w => WriteVarintField(w, 1, d0));
        var dim1 = EncodeMessage(w => WriteVarintField(w, 1, d1));
        var shape = EncodeMessage(w => { WriteBytes(w, 1, dim0); WriteBytes(w, 1, dim1); });
        var tensorType = EncodeMessage(w => { WriteVarintField(w, 1, elemType); WriteBytes(w, 2, shape); });
        var typeProto = EncodeMessage(w => WriteBytes(w, 1, tensorType));
        return EncodeMessage(w => { WriteString(w, 1, name); WriteBytes(w, 2, typeProto); });
    }

    private static byte[] EncodeMessage(Action<MemoryStream> write)
    {
        using var ms = new MemoryStream();
        write(ms);
        return ms.ToArray();
    }

    private static void WriteVarintField(MemoryStream ms, int field, long value)
    {
        WriteVarint(ms, (ulong)((field << 3) | 0));
        WriteVarint(ms, (ulong)value);
    }

    private static void WriteString(MemoryStream ms, int field, string s) =>
        WriteBytes(ms, field, Encoding.UTF8.GetBytes(s));

    private static void WriteBytes(MemoryStream ms, int field, byte[] data)
    {
        WriteVarint(ms, (ulong)((field << 3) | 2));
        WriteVarint(ms, (ulong)data.Length);
        ms.Write(data, 0, data.Length);
    }

    private static void WriteVarint(MemoryStream ms, ulong v)
    {
        while (v >= 0x80)
        {
            ms.WriteByte((byte)((v & 0x7F) | 0x80));
            v >>= 7;
        }
        ms.WriteByte((byte)v);
    }
}
