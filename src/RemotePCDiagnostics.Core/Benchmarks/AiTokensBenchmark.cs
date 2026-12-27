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

/// <summary>Weight precision for the synthetic LLM transformer-block benchmark.</summary>
public enum AiTokensPrecision
{
    /// <summary>4-bit weight-only quantization (<c>com.microsoft::MatMulNBits</c>, block size 32, FP16 activations) — standard on-device LLM inference.</summary>
    Int4,
    /// <summary>8-bit full QDQ quantization (standard ONNX <c>QuantizeLinear</c>/<c>DequantizeLinear</c> W8A8 for QNN HTP / OpenVINO / VitisAI NPUs).</summary>
    Int8,
    /// <summary>Unquantized 16-bit floating-point weights and activations.</summary>
    Fp16,
    /// <summary>Unquantized 32-bit floating-point fallback.</summary>
    Fp32,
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
    public const int DefaultLayersPerGraph = 4;
    public const int DefaultPrefillSeqLen = 128;
    public const int DefaultDecodeSeqLen = 1;
    public const int DefaultInt4BlockSize = 32;

    private const long IrVersion = 8;
    private const long OpsetVersion = 17;
    private const long MsDomainOpsetVersion = 1;
    private const int TensorDataTypeFloat = 1;
    private const int TensorDataTypeUint8 = 2;
    private const int TensorDataTypeInt8 = 3;
    private const int TensorDataTypeFloat16 = 10;

    public static string PrecisionLabel(AiTokensPrecision precision) => precision switch
    {
        AiTokensPrecision.Int4 => "INT4",
        AiTokensPrecision.Int8 => "INT8",
        AiTokensPrecision.Fp16 => "FP16",
        _ => "FP32",
    };

    /// <summary>
    /// Builds a single transformer decoder layer with weights embedded as ONNX initializers so they stay resident on GPU/NPU:
    /// Q/K/V/O attention projections (<c>[S, H] × [H, H]</c>) + residual + MLP Up/ReLU/Down (<c>[S, H] × [H, F] × [F, H]</c>) + residual.
    /// </summary>
    public static byte[] BuildDecoderLayer(int hiddenSize = DefaultHiddenSize, int ffnSize = DefaultFfnSize, int seqLen = DefaultDecodeSeqLen, bool fp16 = true) =>
        BuildDecoderBlock(hiddenSize, ffnSize, seqLen, fp16 ? AiTokensPrecision.Fp16 : AiTokensPrecision.Fp32, layers: 1);

    /// <summary>
    /// Builds a multi-layer transformer decoder block (<paramref name="layers"/> chained layers) in <paramref name="precision"/>
    /// (<see cref="AiTokensPrecision.Int4"/> via <c>com.microsoft::MatMulNBits</c>, <see cref="AiTokensPrecision.Int8"/> via standard ONNX QDQ,
    /// <see cref="AiTokensPrecision.Fp16"/>, or <see cref="AiTokensPrecision.Fp32"/>).
    /// Chaining multiple layers per graph reduces CPU↔NPU/GPU dispatch overhead and streams distinct weights from RAM.
    /// </summary>
    public static byte[] BuildDecoderBlock(
        int hiddenSize = DefaultHiddenSize,
        int ffnSize = DefaultFfnSize,
        int seqLen = DefaultDecodeSeqLen,
        AiTokensPrecision precision = AiTokensPrecision.Int4,
        int layers = DefaultLayersPerGraph)
    {
        if (hiddenSize <= 0) throw new ArgumentOutOfRangeException(nameof(hiddenSize));
        if (ffnSize <= 0) throw new ArgumentOutOfRangeException(nameof(ffnSize));
        if (seqLen <= 0) throw new ArgumentOutOfRangeException(nameof(seqLen));
        if (layers <= 0) throw new ArgumentOutOfRangeException(nameof(layers));

        bool fp16Activation = precision is AiTokensPrecision.Int4 or AiTokensPrecision.Fp16;
        int elemType = fp16Activation ? TensorDataTypeFloat16 : TensorDataTypeFloat;
        var nodes = new List<byte[]>();
        var initializers = new List<byte[]>();

        string curIn = "X";
        if (precision == AiTokensPrecision.Int8)
        {
            // Full QDQ W8A8: quantize FP32 input activations to UINT8 once at graph entry so QNN HTP / OpenVINO / VitisAI
            // compile the entire multi-layer decoder block as a single native INT8 NPU graph with zero CPU fallback.
            initializers.Add(ScalarFp32Initializer("qdq_act_scale", 0.02f));
            initializers.Add(ScalarUint8Initializer("qdq_act_zp", 128));
            initializers.Add(ScalarInt8Initializer("qdq_w_zp", 0));
            curIn = AddQdqActivation(nodes, "X", "X_qdq");
        }

        for (int layer = 0; layer < layers; layer++)
        {
            string p = layers == 1 ? "" : $"L{layer}_";
            string xIn = curIn;
            string yOut = layer == layers - 1 ? "Y" : $"{p}Y";
            int seedBase = layer * 10;

            string qOut = AddLinear(nodes, initializers, xIn, $"{p}Wq", $"{p}Q", hiddenSize, hiddenSize, precision, seedBase + 1);
            string kOut = AddLinear(nodes, initializers, xIn, $"{p}Wk", $"{p}K", hiddenSize, hiddenSize, precision, seedBase + 2);
            string vOut = AddLinear(nodes, initializers, xIn, $"{p}Wv", $"{p}V", hiddenSize, hiddenSize, precision, seedBase + 3);
            string qkOut = AddQdqOp(nodes, "Add", [qOut, kOut], $"{p}QK", precision);
            string qkvOut = AddQdqOp(nodes, "Add", [qkOut, vOut], $"{p}QKV", precision);
            string oOut = AddLinear(nodes, initializers, qkvOut, $"{p}Wo", $"{p}O", hiddenSize, hiddenSize, precision, seedBase + 4);
            string r1Out = AddQdqOp(nodes, "Add", [xIn, oOut], $"{p}R1", precision);
            string uOut = AddLinear(nodes, initializers, r1Out, $"{p}Wup", $"{p}U", hiddenSize, ffnSize, precision, seedBase + 5);
            string u2Out = AddQdqOp(nodes, "Relu", [uOut], $"{p}U2", precision);
            string dOut = AddLinear(nodes, initializers, u2Out, $"{p}Wdown", $"{p}D", ffnSize, hiddenSize, precision, seedBase + 6);
            if (precision == AiTokensPrecision.Int8 && layer == layers - 1)
            {
                nodes.Add(Node("Add", [r1Out, dOut], [$"{p}Y_raw"]));
                nodes.Add(Node("QuantizeLinear", [$"{p}Y_raw", "qdq_act_scale", "qdq_act_zp"], [$"{p}Y_q"]));
                nodes.Add(Node("DequantizeLinear", [$"{p}Y_q", "qdq_act_scale", "qdq_act_zp"], [yOut]));
                curIn = yOut;
            }
            else
            {
                curIn = AddQdqOp(nodes, "Add", [r1Out, dOut], yOut, precision);
            }
        }

        var inputX = ValueInfo("X", seqLen, hiddenSize, elemType);
        var outputY = ValueInfo("Y", seqLen, hiddenSize, elemType);

        var graph = EncodeMessage(w =>
        {
            foreach (var node in nodes) WriteBytes(w, 1, node);
            WriteString(w, 2, layers == 1 ? "llm_decoder_layer" : $"llm_decoder_block_{layers}L");
            foreach (var init in initializers) WriteBytes(w, 5, init);
            WriteBytes(w, 11, inputX);
            WriteBytes(w, 12, outputY);
        });

        var opset = EncodeMessage(w =>
        {
            WriteString(w, 1, "");
            WriteVarintField(w, 2, OpsetVersion);
        });

        byte[]? msOpset = precision == AiTokensPrecision.Int4
            ? EncodeMessage(w =>
            {
                WriteString(w, 1, "com.microsoft");
                WriteVarintField(w, 2, MsDomainOpsetVersion);
            })
            : null;

        return EncodeMessage(w =>
        {
            WriteVarintField(w, 1, IrVersion);
            WriteBytes(w, 7, graph);
            WriteBytes(w, 8, opset);
            if (msOpset is not null) WriteBytes(w, 8, msOpset);
        });
    }

    private static string AddQdqActivation(List<byte[]> nodes, string input, string baseName)
    {
        string q = baseName + "_q";
        string dq = baseName + "_dq";
        nodes.Add(Node("QuantizeLinear", [input, "qdq_act_scale", "qdq_act_zp"], [q]));
        nodes.Add(Node("DequantizeLinear", [q, "qdq_act_scale", "qdq_act_zp"], [dq]));
        return dq;
    }

    private static string AddQdqOp(List<byte[]> nodes, string opType, string[] inputs, string output, AiTokensPrecision precision)
    {
        if (precision != AiTokensPrecision.Int8)
        {
            nodes.Add(Node(opType, inputs, [output]));
            return output;
        }
        string raw = output + "_raw";
        nodes.Add(Node(opType, inputs, [raw]));
        return AddQdqActivation(nodes, raw, output);
    }

    private static string AddLinear(
        List<byte[]> nodes,
        List<byte[]> initializers,
        string input,
        string weightName,
        string output,
        int k,
        int n,
        AiTokensPrecision precision,
        int seed)
    {
        switch (precision)
        {
            case AiTokensPrecision.Int4:
            {
                int blockSize = k >= DefaultInt4BlockSize && k % DefaultInt4BlockSize == 0 ? DefaultInt4BlockSize : 16;
                int blocksPerCol = (k + blockSize - 1) / blockSize;
                int blobSize = blockSize / 2;
                string bName = weightName + "_q4";
                string scaleName = weightName + "_s4";
                initializers.Add(Int4WeightInitializer(bName, n, blocksPerCol, blobSize, seed));
                initializers.Add(Int4ScaleInitializer(scaleName, n * blocksPerCol, k));
                nodes.Add(MatMulNBitsNode(input, bName, scaleName, output, k, n, bits: 4, blockSize));
                return output;
            }
            case AiTokensPrecision.Int8:
            {
                string qName = weightName + "_q8";
                string scaleName = weightName + "_s8";
                string dqName = weightName + "_dq";
                string rawOut = output + "_raw";
                initializers.Add(Int8WeightInitializer(qName, k, n, seed));
                initializers.Add(ScalarFp32Initializer(scaleName, 1f / (64f * MathF.Sqrt(k))));
                nodes.Add(Node("DequantizeLinear", [qName, scaleName, "qdq_w_zp"], [dqName]));
                nodes.Add(Node("MatMul", [input, dqName], [rawOut]));
                return AddQdqActivation(nodes, rawOut, output);
            }
            default:
                initializers.Add(WeightInitializer(weightName, k, n, fp16: precision == AiTokensPrecision.Fp16, seed));
                nodes.Add(Node("MatMul", [input, weightName], [output]));
                return output;
        }
    }

    private static byte[] MatMulNBitsNode(string a, string b, string scales, string y, int k, int n, int bits, int blockSize) => EncodeMessage(w =>
    {
        WriteString(w, 1, a);
        WriteString(w, 1, b);
        WriteString(w, 1, scales);
        WriteString(w, 2, y);
        WriteString(w, 4, "MatMulNBits");
        WriteBytes(w, 5, IntAttribute("K", k));
        WriteBytes(w, 5, IntAttribute("N", n));
        WriteBytes(w, 5, IntAttribute("bits", bits));
        WriteBytes(w, 5, IntAttribute("block_size", blockSize));
        WriteString(w, 7, "com.microsoft");
    });

    private static byte[] IntAttribute(string name, long value) => EncodeMessage(w =>
    {
        WriteString(w, 1, name);
        WriteVarintField(w, 3, value);
        WriteVarintField(w, 20, 2); // AttributeProto.INT
    });

    private static byte[] Int4WeightInitializer(string name, int n, int blocksPerCol, int blobSize, int seed)
    {
        int totalBytes = n * blocksPerCol * blobSize;
        var raw = new byte[totalBytes];
        for (int i = 0; i < totalBytes; i++)
        {
            // Two unsigned 4-bit values centered around zero-point 8 (range 4..12) to stay well-conditioned.
            int lo = 4 + ((i * 37 + seed * 13) % 9);
            int hi = 4 + ((i * 53 + seed * 7) % 9);
            raw[i] = (byte)((hi << 4) | (lo & 0x0F));
        }

        return EncodeMessage(w =>
        {
            WriteVarintField(w, 1, n);
            WriteVarintField(w, 1, blocksPerCol);
            WriteVarintField(w, 1, blobSize);
            WriteVarintField(w, 2, TensorDataTypeUint8);
            WriteString(w, 8, name);
            WriteBytes(w, 9, raw);
        });
    }

    private static byte[] Int4ScaleInitializer(string name, int totalBlocks, int k)
    {
        var raw = new byte[totalBlocks * 2];
        var scale = (Half)(1f / (8f * MathF.Sqrt(k)));
        for (int i = 0; i < totalBlocks; i++)
            BinaryPrimitives.WriteHalfLittleEndian(raw.AsSpan(i * 2, 2), scale);

        return EncodeMessage(w =>
        {
            WriteVarintField(w, 1, totalBlocks);
            WriteVarintField(w, 2, TensorDataTypeFloat16);
            WriteString(w, 8, name);
            WriteBytes(w, 9, raw);
        });
    }

    private static byte[] Int8WeightInitializer(string name, int rows, int cols, int seed)
    {
        int count = rows * cols;
        var raw = new byte[count];
        for (int i = 0; i < count; i++)
        {
            sbyte v = (sbyte)(((i * 37 + seed * 13) % 97) - 48);
            raw[i] = unchecked((byte)v);
        }

        return EncodeMessage(w =>
        {
            WriteVarintField(w, 1, rows);
            WriteVarintField(w, 1, cols);
            WriteVarintField(w, 2, TensorDataTypeInt8);
            WriteString(w, 8, name);
            WriteBytes(w, 9, raw);
        });
    }

    private static byte[] ScalarFp32Initializer(string name, float value)
    {
        var raw = new byte[4];
        BinaryPrimitives.WriteSingleLittleEndian(raw, value);
        return EncodeMessage(w =>
        {
            WriteVarintField(w, 2, TensorDataTypeFloat);
            WriteString(w, 8, name);
            WriteBytes(w, 9, raw);
        });
    }

    private static byte[] ScalarUint8Initializer(string name, byte value) => EncodeMessage(w =>
    {
        WriteVarintField(w, 2, TensorDataTypeUint8);
        WriteString(w, 8, name);
        WriteBytes(w, 9, [value]);
    });

    private static byte[] ScalarInt8Initializer(string name, sbyte value) => EncodeMessage(w =>
    {
        WriteVarintField(w, 2, TensorDataTypeInt8);
        WriteString(w, 8, name);
        WriteBytes(w, 9, [unchecked((byte)value)]);
    });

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
